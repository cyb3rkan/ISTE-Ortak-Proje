/**
 * Saniye cinsinden geri sayım.
 *
 * Bitiş zamanı `Date.now()` ile tutulur ve kalan süre her tikte ondan
 * hesaplanır: arka plandaki sekmede zamanlayıcılar seyrekleşse de gösterilen
 * süre kaymaz. Aralık yalnızca sayım sürerken çalışır ve bileşen ayrılınca
 * temizlenir.
 */

import { useCallback, useEffect, useState } from "react";

export interface Countdown {
  /** Kalan tam saniye (0 = bitti). */
  remaining: number;
  /** `seconds` saniyelik yeni bir sayım başlatır. */
  start: (seconds: number) => void;
}

function secondsLeft(endAt: number | null): number {
  return endAt === null ? 0 : Math.max(0, Math.ceil((endAt - Date.now()) / 1000));
}

export function useCountdown(initialSeconds = 0): Countdown {
  const [endAt, setEndAt] = useState<number | null>(() =>
    initialSeconds > 0 ? Date.now() + initialSeconds * 1000 : null,
  );
  const [remaining, setRemaining] = useState(() => secondsLeft(endAt));

  useEffect(() => {
    if (endAt === null) return;
    setRemaining(secondsLeft(endAt));
    const timer = window.setInterval(() => {
      const left = secondsLeft(endAt);
      setRemaining(left);
      if (left === 0) {
        window.clearInterval(timer);
        setEndAt(null);
      }
    }, 250);
    return () => window.clearInterval(timer);
  }, [endAt]);

  const start = useCallback((seconds: number) => {
    setEndAt(seconds > 0 ? Date.now() + seconds * 1000 : null);
    setRemaining(Math.max(0, Math.ceil(seconds)));
  }, []);

  return { remaining, start };
}
