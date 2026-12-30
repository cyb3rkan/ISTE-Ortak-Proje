/**
 * Duyurular — `/announcements` (bütün roller): son 50 duyuru. Açılınca
 * görülenler okundu sayılır. Yönetici aynı sayfada yayınlar, yayından kaldırır
 * ve geçmişten kalıcı siler. Metin düz yazıdır; HTML olarak işlenmez.
 */
import { useCallback, useEffect, useRef, useState } from "react";

import { deleteAnnouncement } from "@/auth/adminSystemApi";
import { describeAdminError } from "@/auth/adminUsersApi";
import type { AnnouncementItem, AnnouncementStatus } from "@/auth/authTypes";
import { AnnouncementTab } from "@/components/admin/AnnouncementTab";
import { ConfirmBox } from "@/components/admin/ConfirmBox";
import { BTN_DANGER, Pill, formatDateTime } from "@/components/admin/adminShared";
import { useAnnouncements } from "@/components/announcement/Announcement";
import { EmptyState } from "@/components/common/EmptyState";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";
import { usePanel } from "@/components/layout/navigation";
import { ApiError } from "@/lib/api";
import { config } from "@/lib/config";

import { AdminHeader } from "./admin/AdminPage";

const STATUS: Readonly<Record<AnnouncementStatus, string>> = {
  active: "Yayında",
  expired: "Süresi doldu",
  removed: "Yayından kaldırıldı",
  replaced: "Yerine yenisi yayınlandı",
};

function endText(item: AnnouncementItem): string {
  if (item.status === "active") return item.expires_at ? `Bitiş: ${formatDateTime(item.expires_at)}` : "Bitiş yok";
  const ended = item.status === "expired" ? item.expires_at : item.ended_at;
  return ended ? `Bitti: ${formatDateTime(ended)}` : "";
}

interface EntryProps {
  item: AnnouncementItem;
  /** Not read before this visit. */
  fresh: boolean;
  /** Only managers delete. */
  onDelete?: (item: AnnouncementItem) => Promise<void>;
}

function Entry({ item, fresh, onDelete }: EntryProps) {
  const active = item.status === "active";
  const [phase, setPhase] = useState<"idle" | "confirming" | "busy">("idle");
  const [error, setError] = useState<string | null>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);
  useEffect(() => {
    if (phase !== "idle" || !returnFocus.current) return;
    returnFocus.current = false;
    buttonRef.current?.focus();
  }, [phase]);

  async function remove() {
    if (!onDelete) return;
    setPhase("busy");
    setError(null);
    try {
      await onDelete(item); // the entry leaves the list
    } catch (err) {
      setError(describeAdminError(err));
      returnFocus.current = true;
      setPhase("idle");
    }
  }

  return (
    <li
      data-testid={`announcement-${item.id}`}
      data-status={item.status}
      className={`space-y-2 rounded-xl border p-4 text-sm ${
        active ? "border-accent/50 bg-accent/10 text-slate-50" : "border-surface-border bg-black/10 text-slate-400"
      }`}
    >
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <Pill tone={active ? "ok" : "off"}>{STATUS[item.status]}</Pill>
        {item.level === "warning" ? <Pill tone={active ? "warn" : "off"}>Önemli</Pill> : null}
        {fresh ? <Pill tone="neutral">Yeni</Pill> : null}
        <time dateTime={item.published_at} className={active ? "text-slate-300" : undefined}>
          {formatDateTime(item.published_at)}
        </time>
      </div>
      <p className="whitespace-pre-wrap wrap-anywhere">{item.message}</p>
      {endText(item) ? <p className={`text-xs ${active ? "text-slate-300" : ""}`}>{endText(item)}</p> : null}
      {!onDelete ? null : phase === "confirming" ? (
        <ConfirmBox
          question={
            active
              ? "Bu duyuru kalıcı silinsin mi? Yayından kalkar, geçmişten de silinir ve geri alınamaz."
              : "Bu duyuru kalıcı silinsin mi? Geçmişten silinir ve geri alınamaz."
          }
          confirmLabel="Evet, kalıcı sil"
          onConfirm={() => void remove()}
          onCancel={() => {
            returnFocus.current = true;
            setPhase("idle");
          }}
        />
      ) : (
        <button
          ref={buttonRef}
          type="button"
          disabled={phase === "busy"}
          aria-label={`Kalıcı sil: ${item.message.slice(0, 60)}`}
          onClick={() => setPhase("confirming")}
          className={BTN_DANGER}
        >
          {phase === "busy" ? "Siliniyor…" : "Kalıcı sil"}
        </button>
      )}
      {error ? <p role="alert" className="text-red-300">{error}</p> : null}
    </li>
  );
}

export function AnnouncementsPage() {
  const panel = usePanel();
  const manager = panel === "manager";
  const { items, unread, owner, refresh, change, markRead } = useAnnouncements();
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const noticeRef = useRef<HTMLParagraphElement>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      await refresh();
    } catch (err) {
      setError(describeAdminError(err));
    }
  }, [refresh]);
  useEffect(() => {
    if (owner !== null) void load();
  }, [owner, load]);

  // What was new keeps its mark during this visit, also after it counts as read.
  const [fresh, setFresh] = useState<ReadonlySet<number>>(new Set());
  useEffect(() => setFresh(new Set()), [owner]);
  // Everything on the page counts as seen, up to the largest id. An unknown
  // count (the system administrator) has nothing to mark.
  useEffect(() => {
    if (!items?.length || !unread || document.hidden) return;
    const unseen = items.filter((i) => i.read === false && i.status !== "removed").map((i) => i.id);
    setFresh((prev) => new Set([...prev, ...unseen]));
    markRead(Math.max(...items.map((i) => i.id)));
  }, [items, unread, markRead]);

  const remove = useCallback(
    async (item: AnnouncementItem) => {
      let text = "Duyuru kalıcı olarak silindi.";
      try {
        await deleteAnnouncement(item.id);
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 404)) throw err;
        text = "Bu duyuru zaten silinmişti.";
      }
      change((prev) => ({
        ...prev,
        items: prev.items?.filter((i) => i.id !== item.id) ?? null,
        announcement: item.status === "active" ? null : prev.announcement,
      }));
      setNotice(text);
      noticeRef.current?.focus(); // the button that had the focus is gone
      void refresh().catch(() => undefined);
    },
    [change, refresh],
  );

  if (config.authMode !== "jwt") {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold text-slate-100">Duyurular</h1>
        <EmptyState title="Duyurular oturum açınca görünür." description="Bu kurulumda oturum açma kapalı." />
      </div>
    );
  }

  const history = (
    <section aria-labelledby="announcement-history" className="glass min-w-0 rounded-2xl p-5">
      <h2 id="announcement-history" className="font-semibold text-slate-100">Son duyurular</h2>
      <p className="mt-0.5 text-xs text-slate-400">
        En yeni 50 duyuru.
        {manager ? " “Kalıcı sil” duyuruyu geçmişten de siler; yalnızca üst banttan kaldırmak için “Duyuruyu kaldır”ı kullanın." : ""}
      </p>
      <p ref={noticeRef} tabIndex={-1} role="status" className={notice ? "mt-2 text-sm text-emerald-300 outline-none" : "sr-only"}>
        {notice}
      </p>
      <div className="mt-3 space-y-3">
        {error ? <ErrorState message={error} onRetry={() => void load()} /> : null}
        {!items && !error ? <LoadingState label="Duyurular yükleniyor…" /> : null}
        {items?.length === 0 ? <EmptyState title="Henüz duyuru yok." /> : null}
        {items?.length ? (
          <ul className="space-y-3">
            {items.map((item) => (
              <Entry key={item.id} item={item} fresh={fresh.has(item.id)} onDelete={manager ? remove : undefined} />
            ))}
          </ul>
        ) : null}
      </div>
    </section>
  );

  return (
    <div className={`mx-auto space-y-5 ${manager ? "max-w-7xl" : "max-w-3xl"}`}>
      {panel ? <AdminHeader title="Duyurular" /> : <h1 className="text-2xl font-bold text-slate-100">Duyurular</h1>}
      {manager ? (
        <div className="grid items-start gap-4 lg:grid-cols-2">
          <AnnouncementTab />
          {history}
        </div>
      ) : (
        history
      )}
    </div>
  );
}
