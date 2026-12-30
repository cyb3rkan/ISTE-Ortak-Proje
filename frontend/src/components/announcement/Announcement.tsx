/**
 * Duyurular: aktif olan, oturum açmış herkese üst bantta; okunmamış sayısı
 * menüde. İkisi de tek istekten (GET /announcements) türetilir.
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

import { listAnnouncements, markAnnouncementsRead } from "@/auth/adminSystemApi";
import type { Announcement, AnnouncementItem } from "@/auth/authTypes";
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

interface Shown {
  /** The last 50 announcements; null until they have been read. */
  items: readonly AnnouncementItem[] | null;
  /** The one the banner shows. */
  announcement: Announcement | null;
  /** Null when unknown or for an account without read marks: no badge then. */
  unread: number | null;
}
const NOTHING: Shown = { items: null, announcement: null, unread: null };

/** The active entry in the banner's form; `published_at` and `updated_at` are the same stored time. */
function activeOf(items: readonly AnnouncementItem[]): Announcement | null {
  const active = items.find((i) => i.status === "active");
  return active
    ? { message: active.message, level: active.level, expires_at: active.expires_at, updated_at: active.published_at }
    : null;
}

interface AnnouncementContextValue extends Shown {
  /** The signed-in account these values belong to; null before the first check may run. */
  owner: string | null;
  /** Reads the list on the user's behalf (joins a check already running); rejects when it cannot. */
  refresh: () => Promise<void>;
  /** Shows a change this session made without waiting for the next read. */
  change: (fn: (shown: Shown) => Shown) => void;
  /** Marks everything up to `id` as read; quiet when it fails (the badge stays). */
  markRead: (id: number) => void;
}

const AnnouncementContext = createContext<AnnouncementContextValue>({
  ...NOTHING,
  owner: null,
  refresh: () => Promise.resolve(),
  change: () => undefined,
  markRead: () => undefined,
});

export function useAnnouncements(): AnnouncementContextValue {
  return useContext(AnnouncementContext);
}

export function AnnouncementProvider({ children }: { children: ReactNode }) {
  const { status, user } = useAuth();
  const username = config.authMode === "jwt" && status === "authenticated" && user ? user.username : null;
  const [shown, setShown] = useState<Shown>(NOTHING);
  const [owner, setOwner] = useState<string | null>(null);
  // A response that started before a newer request or a local change is stale.
  const generation = useRef(0);
  const running = useRef<Promise<void> | null>(null);

  const change = useCallback((fn: (shown: Shown) => Shown) => {
    generation.current += 1;
    running.current = null; // its answer will be dropped: nobody may join it
    setShown(fn);
  }, []);

  const read = useCallback((background: boolean): Promise<void> => {
    generation.current += 1;
    const mine = generation.current;
    const request = (async () => {
      try {
        const list = await listAnnouncements({ background });
        if (mine !== generation.current) return;
        setShown({ items: list.announcements, announcement: activeOf(list.announcements), unread: list.unread_count });
      } finally {
        if (mine === generation.current) running.current = null;
      }
    })();
    running.current = request;
    return request;
  }, []);

  const refresh = useCallback(async () => {
    try {
      if (running.current) return await running.current;
    } catch {
      // The background check may not renew the session; this read may.
    }
    await read(false);
  }, [read]);

  const markRead = useCallback((id: number) => {
    const mine = generation.current;
    markAnnouncementsRead(id).then(
      (unread) => {
        if (mine === generation.current) change((prev) => ({ ...prev, unread }));
      },
      () => undefined,
    );
  }, [change]);

  useEffect(() => {
    change(() => NOTHING);
    setOwner(username);
    if (username === null) return;
    let left = false;
    let expiredToken = false;

    async function check() {
      if (document.hidden) return;
      try {
        await read(true);
        expiredToken = false;
      } catch (err) {
        // Nothing to show or say: the page must work the same without it.
        expiredToken = !left && err instanceof ApiError && err.status === 401;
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
      left = true;
      generation.current += 1; // an answer still on its way belongs to this account
      running.current = null;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
      stopListening();
    };
  }, [username, change, read]);

  // Hide it at its end time. A time already past means this device's clock is
  // off: the server does not send expired announcements.
  const { announcement } = shown;
  useEffect(() => {
    if (!announcement?.expires_at) return;
    const left = Date.parse(announcement.expires_at) - Date.now();
    if (!(left > 0) || left > MAX_TIMER_MS) return;
    const timer = setTimeout(
      () =>
        change((prev) => ({
          ...prev,
          announcement: null,
          items: prev.items?.map((i) => (i.status === "active" ? { ...i, status: "expired" } : i)) ?? null,
        })),
      left,
    );
    return () => clearTimeout(timer);
  }, [announcement, change]);

  const value = useMemo(
    () => ({ ...shown, owner, refresh, change, markRead }),
    [shown, owner, refresh, change, markRead],
  );
  return <AnnouncementContext.Provider value={value}>{children}</AnnouncementContext.Provider>;
}

/** Unread count of the menu entry; nothing when it is 0 or unknown. */
export function UnreadBadge({ className = "" }: { className?: string }) {
  const { unread } = useAnnouncements();
  if (!unread) return null;
  return (
    <>
      <span
        aria-hidden="true"
        data-testid="unread-badge"
        className={`grid h-4 min-w-4 place-items-center rounded-full bg-red-700 px-1 text-[10px] font-bold leading-none text-white ${className}`}
      >
        {unread}
      </span>
      <span className="sr-only">, {unread} okunmamış duyuru</span>
    </>
  );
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
  const { announcement } = useAnnouncements();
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
