/**
 * Aktif duyuru: oturum açmış herkese üst bantta gösterilir.
 *
 *  - Girişte, sekmeye dönünce ve 5 dakikada bir sorgulanır; sekme gizliyken
 *    istek gönderilmez.
 *  - Arka plan sorgusudur: hata göstermez, oturumu yenilemez ve düşürmez.
 *    Access token'ın süresi dolduysa (401) yeni token alınınca yeniden sorulur.
 *  - Kapatılan duyurunun yalnızca `updated_at` değeri tarayıcıda (kullanıcı
 *    bazında) saklanır. Depolama kullanılamazsa kapatma bu sayfada geçerlidir.
 *  - Metin düz yazıdır; HTML olarak işlenmez.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { getAnnouncement } from "@/auth/adminSystemApi";
import type { Announcement } from "@/auth/authTypes";
import { onNewAccessToken } from "@/auth/tokenStore";
import { useAuth } from "@/auth/useAuth";
import { ApiError } from "@/lib/api";
import { config } from "@/lib/config";

export const POLL_MS = 5 * 60_000;
const MAX_TIMER_MS = 2_147_483_647;
const DISMISSED_PREFIX = "ioc-enricher:announcement-dismissed:";

function readDismissed(username: string): string | null {
  try {
    return window.localStorage.getItem(DISMISSED_PREFIX + username);
  } catch {
    return null; // storage disabled by the browser
  }
}

function writeDismissed(username: string, updatedAt: string): void {
  try {
    window.localStorage.setItem(DISMISSED_PREFIX + username, updatedAt);
  } catch {
    // Not remembered; the banner stays closed until the page is reloaded.
  }
}

interface AnnouncementContextValue {
  announcement: Announcement | null;
  /** Shows a change this session made (publish / clear) without waiting for a poll. */
  setAnnouncement: (next: Announcement | null) => void;
}

const AnnouncementContext = createContext<AnnouncementContextValue>({
  announcement: null,
  setAnnouncement: () => undefined,
});

export function useAnnouncement(): AnnouncementContextValue {
  return useContext(AnnouncementContext);
}

export function AnnouncementProvider({ children }: { children: ReactNode }) {
  const { status, user } = useAuth();
  const username = config.authMode === "jwt" && status === "authenticated" && user ? user.username : null;
  const [announcement, setState] = useState<Announcement | null>(null);
  // A response that started before a newer request or a local change is stale.
  const generation = useRef(0);

  const setAnnouncement = useCallback((next: Announcement | null) => {
    generation.current += 1;
    setState(next);
  }, []);

  useEffect(() => {
    setAnnouncement(null);
    if (username === null) return;
    const controller = new AbortController();
    let expiredToken = false;

    async function check() {
      if (document.hidden) return;
      generation.current += 1;
      const mine = generation.current;
      try {
        const next = await getAnnouncement({ signal: controller.signal, background: true });
        expiredToken = false;
        if (!controller.signal.aborted && mine === generation.current) setState(next);
      } catch (err) {
        // Nothing to show or say: the page must work the same without it.
        expiredToken = err instanceof ApiError && err.status === 401;
      }
    }

    const onVisible = () => void check();
    void check();
    const timer = setInterval(() => void check(), POLL_MS);
    document.addEventListener("visibilitychange", onVisible);
    const stopListening = onNewAccessToken(() => {
      if (expiredToken) void check();
    });
    return () => {
      controller.abort();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
      stopListening();
    };
  }, [username, setAnnouncement]);

  // Hide it at its end time. A time already past means this device's clock is
  // off: the server does not send expired announcements.
  useEffect(() => {
    if (!announcement?.expires_at) return;
    const left = Date.parse(announcement.expires_at) - Date.now();
    if (!(left > 0) || left > MAX_TIMER_MS) return;
    const timer = setTimeout(() => setAnnouncement(null), left);
    return () => clearTimeout(timer);
  }, [announcement, setAnnouncement]);

  const value = useMemo(() => ({ announcement, setAnnouncement }), [announcement, setAnnouncement]);
  return <AnnouncementContext.Provider value={value}>{children}</AnnouncementContext.Provider>;
}

interface ViewProps {
  message: string;
  level: string;
  testId: string;
  action?: ReactNode;
}

/** The look of an announcement: the banner and the panel's preview share it. */
export function AnnouncementView({ message, level, testId, action }: ViewProps) {
  const warning = level === "warning";
  return (
    <div
      data-testid={testId}
      className={`flex items-start gap-3 border-b px-3 py-2 text-sm sm:px-4 ${
        warning ? "border-amber-400/35 bg-amber-400/10 text-amber-100" : "border-accent/35 bg-accent/10 text-slate-100"
      }`}
    >
      <span
        aria-hidden="true"
        className={`mt-0.5 grid h-5 w-5 flex-none place-items-center rounded-full border text-xs font-bold ${
          warning ? "border-amber-300/60 text-amber-200" : "border-accent/60 text-slate-100"
        }`}
      >
        {warning ? "!" : "i"}
      </span>
      <div className="min-w-0 flex-1">
        <p className="text-xs font-semibold">{warning ? "Önemli duyuru" : "Duyuru"}</p>
        {/* Up to 300 lines are possible: scroll inside, keep the page usable. */}
        <p className="max-h-32 overflow-y-auto whitespace-pre-wrap wrap-anywhere">{message}</p>
      </div>
      {action}
    </div>
  );
}

export function AnnouncementBanner() {
  const { user } = useAuth();
  const { announcement } = useAnnouncement();
  const [closed, setClosed] = useState<string | null>(null);
  const username = user?.username ?? "";
  const id = announcement?.updated_at ?? null;
  const visible = announcement !== null && id !== closed && readDismissed(username) !== id;

  return (
    <div role="status">
      {visible ? (
        <AnnouncementView
          testId="announcement-banner"
          message={announcement.message}
          level={announcement.level}
          action={
            <button
              type="button"
              aria-label="Duyuruyu kapat"
              onClick={() => {
                setClosed(announcement.updated_at);
                writeDismissed(username, announcement.updated_at);
              }}
              className="grid h-9 w-9 flex-none place-items-center rounded-lg hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-accent"
            >
              <span aria-hidden="true">✕</span>
            </button>
          }
        />
      ) : null}
    </div>
  );
}
