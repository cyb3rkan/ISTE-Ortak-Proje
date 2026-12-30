/**
 * Duyurular sayfasının Yönetici bölümü: yaz, önizle, yayınla, yayından kaldır.
 * Tek aktif duyuru vardır; yenisi öncekinin yerine geçer. Önizleme, üst bantla aynı
 * bileşendir ve metni düz yazı olarak basar.
 */
import { useId, useState, type FormEvent } from "react";

import { clearAnnouncement, publishAnnouncement } from "@/auth/adminSystemApi";
import { describeAdminError } from "@/auth/adminUsersApi";
import type { AnnouncementLevel } from "@/auth/authTypes";
import { AnnouncementView, useAnnouncements } from "@/components/announcement/Announcement";

import { ConfirmedAction } from "./ConfirmedAction";
import { BTN_PRIMARY } from "./adminShared";

const MESSAGE_MAX = 300;
const LEVELS: ReadonlyArray<{ value: AnnouncementLevel; label: string }> = [
  { value: "info", label: "Bilgi" },
  { value: "warning", label: "Uyarı" },
];
const FIELD = "w-full rounded-lg border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100";

export function AnnouncementTab() {
  const { announcement: active, change, refresh } = useAnnouncements();
  const id = useId();
  const [message, setMessage] = useState("");
  const [level, setLevel] = useState<AnnouncementLevel>("info");
  const [until, setUntil] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");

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
      const saved = await publishAnnouncement({ message: text, level, expires_at: end ? end.toISOString() : null });
      change((prev) => ({ ...prev, announcement: saved }));
      void refresh().catch(() => undefined); // the history; the banner already shows it
      setMessage("");
      setUntil("");
      setNotice("Duyuru yayınlandı.");
    } catch (err) {
      setError(describeAdminError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <section aria-labelledby={`${id}-new`} className="glass rounded-2xl p-5">
        <h2 id={`${id}-new`} className="font-semibold text-slate-100">Yeni duyuru</h2>
        <p className="mt-0.5 text-xs text-slate-400">
          Oturum açmış herkes sayfanın üstünde görür. Yayınlanan duyuru öncekinin yerine geçer; önceki geçmişte kalır.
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
          {/* Stays mounted after the removal so that its result can be read. */}
          <ConfirmedAction
            title="Yayından kaldır"
            description="Üst bant herkes için kalkar. Duyuru silinmez, geçmişte görünmeye devam eder."
            unavailable={active ? null : "Yayında duyuru yok."}
            buttonLabel="Duyuruyu kaldır"
            question="Yayındaki duyuru kaldırılsın mı? Üst banttan kalkar, geçmişte kalır."
            confirmLabel="Evet, kaldır"
            run={async () => {
              const cleared = await clearAnnouncement();
              setNotice("");
              change((prev) => ({
                ...prev,
                announcement: null,
                items: prev.items?.map((i) => (i.status === "active" ? { ...i, status: "removed" } : i)) ?? null,
              }));
              void refresh().catch(() => undefined);
              return { text: cleared ? "Duyuru kaldırıldı." : "Yayında duyuru yoktu." };
            }}
          />
        </div>
      </section>
    </div>
  );
}
