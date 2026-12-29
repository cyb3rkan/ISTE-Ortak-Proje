/**
 * Duyuru sekmesi (iki yönetici seviyesinde de): yaz, önizle, yayınla, kaldır.
 * Tek duyuru vardır; yenisi öncekinin yerine geçer. Önizleme, üst bantla aynı
 * bileşendir ve metni düz yazı olarak basar.
 */
import { useCallback, useEffect, useId, useState, type FormEvent } from "react";

import { clearAnnouncement, getAnnouncement, publishAnnouncement } from "@/auth/adminSystemApi";
import { describeAdminError } from "@/auth/adminUsersApi";
import type { Announcement, AnnouncementLevel } from "@/auth/authTypes";
import { AnnouncementView, useAnnouncement } from "@/components/announcement/Announcement";
import { ErrorState } from "@/components/common/ErrorState";
import { LoadingState } from "@/components/common/LoadingState";

import { ConfirmedAction } from "./ConfirmedAction";
import { BTN_PRIMARY, formatDateTime } from "./adminShared";

const MESSAGE_MAX = 300;
const LEVELS: ReadonlyArray<{ value: AnnouncementLevel; label: string }> = [
  { value: "info", label: "Bilgi" },
  { value: "warning", label: "Uyarı" },
];
const FIELD = "w-full rounded-lg border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100";

type Current = { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; value: Announcement | null };

export function AnnouncementTab() {
  const { setAnnouncement } = useAnnouncement();
  const id = useId();
  const [current, setCurrent] = useState<Current>({ kind: "loading" });
  const [message, setMessage] = useState("");
  const [level, setLevel] = useState<AnnouncementLevel>("info");
  const [until, setUntil] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");

  const load = useCallback(async (signal?: AbortSignal) => {
    setCurrent({ kind: "loading" });
    try {
      const value = await getAnnouncement({ signal });
      if (!signal?.aborted) setCurrent({ kind: "ready", value });
    } catch (err) {
      if (!signal?.aborted) setCurrent({ kind: "error", message: describeAdminError(err) });
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  function show(value: Announcement | null) {
    setCurrent({ kind: "ready", value });
    setAnnouncement(value);
  }

  async function publish(event: FormEvent) {
    event.preventDefault();
    // Tabs (pasted text) are the one common character the server refuses.
    const text = message.replace(/\t/g, " ").trim();
    if (!text || busy) return;
    setError(null);
    setNotice("");
    const end = until ? new Date(until) : null;
    if (end && !(end.getTime() > Date.now())) {
      setError("Bitiş zamanı gelecekte olmalı.");
      return;
    }
    setBusy(true);
    try {
      show(await publishAnnouncement({ message: text, level, expires_at: end ? end.toISOString() : null }));
      setMessage("");
      setUntil("");
      setNotice("Duyuru yayınlandı.");
    } catch (err) {
      setError(describeAdminError(err));
    } finally {
      setBusy(false);
    }
  }

  const active = current.kind === "ready" ? current.value : null;

  return (
    <div className="grid items-start gap-4 lg:grid-cols-2">
      <section aria-labelledby={`${id}-new`} className="glass rounded-2xl p-5">
        <h2 id={`${id}-new`} className="font-semibold text-slate-100">Yeni duyuru</h2>
        <p className="mt-0.5 text-xs text-slate-400">
          Oturum açmış herkes sayfanın üstünde görür. Yayınlanan duyuru, öncekinin yerine geçer.
        </p>
        <form onSubmit={(e) => void publish(e)} noValidate className="mt-4 space-y-4">
          <div>
            <label htmlFor={`${id}-text`} className="mb-1 block text-sm text-slate-200">Duyuru metni</label>
            <textarea
              id={`${id}-text`}
              rows={4}
              maxLength={MESSAGE_MAX}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              aria-describedby={`${id}-count`}
              className={FIELD}
            />
            <p id={`${id}-count`} className="mt-1 text-xs tabular-nums text-slate-400">
              {message.length} / {MESSAGE_MAX} karakter · düz metin
            </p>
          </div>
          <fieldset>
            <legend className="mb-1 text-sm text-slate-200">Düzey</legend>
            <div className="flex gap-2">
              {LEVELS.map((l) => (
                <label
                  key={l.value}
                  className={`flex min-h-10 cursor-pointer items-center gap-2 rounded-lg border px-3 text-sm ${
                    level === l.value ? "border-accent bg-accent/15 text-slate-100" : "border-surface-border text-slate-300"
                  }`}
                >
                  <input
                    type="radio"
                    name={`${id}-level`}
                    checked={level === l.value}
                    onChange={() => setLevel(l.value)}
                  />
                  {l.label}
                </label>
              ))}
            </div>
          </fieldset>
          <div>
            <label htmlFor={`${id}-until`} className="mb-1 block text-sm text-slate-200">Bitiş zamanı (isteğe bağlı)</label>
            <input
              id={`${id}-until`}
              type="datetime-local"
              value={until}
              onChange={(e) => setUntil(e.target.value)}
              aria-describedby={`${id}-until-hint`}
              className={`${FIELD} min-h-10 max-w-64`}
            />
            <p id={`${id}-until-hint`} className="mt-1 text-xs text-slate-400">
              Bu cihazın saatiyle. Boş bırakırsanız kaldırılana kadar kalır.
            </p>
          </div>
          <div>
            <p className="mb-1 text-sm text-slate-200">Önizleme</p>
            {message.trim() ? (
              <div className="overflow-hidden rounded-lg border border-surface-border">
                <AnnouncementView testId="announcement-preview" message={message.trim()} level={level} />
              </div>
            ) : (
              <p className="rounded-lg border border-dashed border-surface-border px-3 py-4 text-center text-xs text-slate-400">
                Metni yazınca burada görünür.
              </p>
            )}
          </div>
          {error ? <p role="alert" className="text-sm text-red-300">{error}</p> : null}
          <button type="submit" disabled={!message.trim() || busy} className={`${BTN_PRIMARY} min-h-10 w-full`}>
            {busy ? "Yayınlanıyor…" : "Yayınla"}
          </button>
        </form>
        <p aria-live="polite" className={notice ? "mt-3 text-sm text-emerald-300" : "sr-only"}>{notice}</p>
      </section>

      <section aria-labelledby={`${id}-now`} data-testid="announcement-current" className="glass rounded-2xl p-5">
        <h2 id={`${id}-now`} className="font-semibold text-slate-100">Yayındaki duyuru</h2>
        <div className="mt-3 space-y-4">
          {current.kind === "loading" ? <LoadingState label="Duyuru yükleniyor…" /> : null}
          {current.kind === "error" ? <ErrorState message={current.message} onRetry={() => void load()} /> : null}
          {active ? (
            <div className="space-y-2">
              <div className="overflow-hidden rounded-lg border border-surface-border">
                <AnnouncementView testId="announcement-active" message={active.message} level={active.level} />
              </div>
              <p className="text-xs text-slate-400">
                Yayın: {formatDateTime(active.updated_at)} ·{" "}
                {active.expires_at ? `Bitiş: ${formatDateTime(active.expires_at)}` : "Bitiş yok"}
              </p>
            </div>
          ) : null}
          {current.kind === "ready" ? (
            // Stays mounted after the removal so that its result can be read.
            <ConfirmedAction
              title="Yayından kaldır"
              description="Bant herkes için kalkar."
              unavailable={active ? null : "Yayında duyuru yok."}
              buttonLabel="Duyuruyu kaldır"
              question="Yayındaki duyuru kaldırılsın mı?"
              confirmLabel="Evet, kaldır"
              run={async () => {
                const cleared = await clearAnnouncement();
                setNotice("");
                show(null);
                return { text: cleared ? "Duyuru kaldırıldı." : "Yayında duyuru yoktu." };
              }}
            />
          ) : null}
        </div>
      </section>
    </div>
  );
}
