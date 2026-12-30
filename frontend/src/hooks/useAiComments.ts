/**
 * AI comments of the results on one page, kept by `report_id`.
 *
 * - A comment is written only on request; the answer is stored under its own
 *   report, so a late one can never land on another indicator's result.
 * - Everything lives in this component's memory: nothing goes to browser
 *   storage, and leaving the account drops all of it (also answers on the way).
 * - The daily right comes from `GET /me/ai-quota` once, then from every
 *   comment answer, successful or not. There is no polling.
 * - `enabled` is false for administrators, without a session and when user
 *   accounts are off: the control is then not shown at all.
 */
import { useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";

import { adminLevel } from "@/auth/adminLevel";
import { getAiQuota, readAiQuota, requestAiComment } from "@/auth/aiApi";
import type { AiQuota } from "@/auth/aiApi";
import { onNewAccessToken } from "@/auth/tokenStore";
import { AuthContext } from "@/auth/useAuth";
import { ApiError, NetworkError, describeError } from "@/lib/api";
import { config } from "@/lib/config";
import type { AIAnalysisDTO, EnrichmentDTO } from "@/types/api";

export type CommentEntry =
  | { kind: "writing" }
  | { kind: "done"; analysis: AIAnalysisDTO; saved: boolean }
  | {
      kind: "error";
      text: string;
      /** Epoch ms before which asking again is pointless; null when at once. */
      retryAt: number | null;
      /** Asking again for this report cannot help. */
      final: boolean;
      /** A daily limit or the switch: the page-wide state says it, with the renewal time. */
      global: boolean;
    };

export interface AiComments {
  enabled: boolean;
  /** Null while unknown; the server still decides. */
  quota: AiQuota | null;
  available: boolean;
  /** The server-wide daily right is used up until `quota.resets_at`. */
  serverLimit: boolean;
  entry: (reportId: string | null | undefined) => CommentEntry | undefined;
  request: (reportId: string) => void;
  /** The result with its comment in place of the rule-based text; the same object when there is none. */
  apply: <T extends EnrichmentDTO | null | undefined>(result: T) => T;
}

const MAX_TIMER_MS = 2_147_483_647;

function problemCode(err: unknown): string {
  return err instanceof ApiError ? (err.problem?.type?.split("/").pop() ?? "") : "";
}

const TEXT: Readonly<Record<string, string>> = {
  "ai-user-limit": "Bugünkü yorum hakkınız doldu.",
  "ai-server-limit": "Sunucunun bugünkü yorum hakkı doldu; sizin hakkınız azalmadı.",
  "ai-disabled": "Yapay zekâ yorumu şu anda kapalı.",
  "ai-provider-rate-limited": "Yapay zekâ servisi şu an yoğun. Hakkınız azalmadı; biraz sonra yeniden deneyin.",
  "ai-key-invalid": "Sunucunun yapay zekâ ayarında sorun var. Hakkınız azalmadı; Sistem Yöneticisi'ne bildirin.",
  "ai-unreachable": "Yapay zekâ servisine ulaşılamadı. Hakkınız azalmadı; biraz sonra yeniden deneyin.",
  "ai-in-progress": "Bu rapor için yorum hâlâ hazırlanıyor; birazdan yeniden deneyin.",
  "ai-report-format": "Yorum yalnızca JSON olarak kaydedilen raporlara eklenir.",
  "ai-insufficient-data": "Raporda yorumlanacak provider verisi yok.",
};
const GLOBAL = new Set(["ai-user-limit", "ai-server-limit", "ai-disabled"]);
const FINAL = new Set(["ai-report-format", "ai-insufficient-data"]);

/** Short Turkish text of a refused comment. */
export function describeCommentError(err: unknown): string {
  const code = problemCode(err);
  // Only the server knows whether this attempt used up a right.
  if (code === "ai-answer-invalid" && err instanceof ApiError) return err.message;
  if (TEXT[code]) return TEXT[code];
  if (err instanceof ApiError && err.status === 404) return "Rapor bulunamadı; süresi dolmuş veya silinmiş olabilir.";
  if (err instanceof NetworkError) {
    return "Sunucudan yanıt alınamadı. Yorum yine de yazılmış olabilir; yeniden denerseniz kayıtlı yorum hak harcamadan gelir.";
  }
  return describeError(err);
}

function failure(err: unknown): CommentEntry {
  const wait = err instanceof ApiError ? err.problem?.retry_after_seconds : undefined;
  const code = problemCode(err);
  const global = GLOBAL.has(code);
  return {
    kind: "error",
    text: describeCommentError(err),
    retryAt: !global && typeof wait === "number" && wait > 0 ? Date.now() + wait * 1000 : null,
    final: FINAL.has(code) || (err instanceof ApiError && err.status === 404),
    global,
  };
}

export function useAiComments(): AiComments {
  const auth = useContext(AuthContext);
  const user = auth?.status === "authenticated" ? auth.user : null;
  // The account that may ask; the bootstrap administrator has no e-mail.
  const owner =
    config.authMode === "jwt" && user && adminLevel(user) === null && user.email !== undefined
      ? `${user.username}\n${user.role}`
      : null;

  const [entries, setEntries] = useState<ReadonlyMap<string, CommentEntry>>(new Map());
  const [quota, setQuota] = useState<AiQuota | null>(null);
  const [available, setAvailable] = useState(true);
  const [serverLimit, setServerLimit] = useState(false);
  const ownerRef = useRef(owner);
  const running = useRef(new Set<string>());
  // A quota read that started before a newer answer is stale.
  const quotaTurn = useRef(0);

  const readQuota = useCallback(async (signal?: AbortSignal): Promise<"ok" | "expired" | "failed"> => {
    quotaTurn.current += 1;
    const turn = quotaTurn.current;
    try {
      const next = await getAiQuota(signal);
      if (signal?.aborted || turn !== quotaTurn.current) return "ok";
      setQuota(next.quota);
      setAvailable(next.available);
      setServerLimit(false);
      return "ok";
    } catch (err: unknown) {
      return err instanceof ApiError && err.status === 401 ? "expired" : "failed";
    }
  }, []);

  useEffect(() => {
    ownerRef.current = owner;
    running.current = new Set();
    quotaTurn.current += 1;
    setEntries(new Map());
    setQuota(null);
    setAvailable(true);
    setServerLimit(false);
    if (owner === null) return;
    const controller = new AbortController();
    let expired = false;
    const read = async () => {
      expired = (await readQuota(controller.signal)) === "expired";
    };
    void read();
    const stop = onNewAccessToken(() => {
      if (expired) void read();
    });
    return () => {
      controller.abort();
      stop();
    };
  }, [owner, readQuota]);

  // The rights renew at a known time: one read then, no polling.
  const resetsAt = quota?.resets_at ?? null;
  useEffect(() => {
    if (owner === null || !resetsAt) return;
    const left = Date.parse(resetsAt) - Date.now();
    if (!(left > 0) || left > MAX_TIMER_MS) return;
    const timer = setTimeout(() => void readQuota(), left + 1000);
    return () => clearTimeout(timer);
  }, [owner, resetsAt, readQuota]);

  const request = useCallback(
    (reportId: string) => {
      const asker = ownerRef.current;
      if (asker === null || running.current.has(reportId)) return;
      const mine = running.current;
      mine.add(reportId);
      const store = (entry: CommentEntry) => setEntries((prev) => new Map(prev).set(reportId, entry));
      const takeQuota = (next: AiQuota | null) => {
        if (!next) return;
        quotaTurn.current += 1;
        setQuota(next);
      };
      store({ kind: "writing" });
      void (async () => {
        try {
          const answer = await requestAiComment(reportId);
          if (running.current !== mine) return; // another account by now
          takeQuota(answer.quota);
          store({ kind: "done", analysis: answer.ai_analysis, saved: answer.saved });
        } catch (err: unknown) {
          if (running.current !== mine) return;
          const code = problemCode(err);
          const extra = err instanceof ApiError ? (err.problem as { quota?: unknown } | null)?.quota : undefined;
          const next = readAiQuota(extra);
          takeQuota(next);
          if (code === "ai-disabled") setAvailable(false);
          if (code === "ai-server-limit") setServerLimit(true);
          store(failure(err));
          if (!next && err instanceof NetworkError) void readQuota();
        } finally {
          mine.delete(reportId);
        }
      })();
    },
    [readQuota],
  );

  const entry = useCallback((id: string | null | undefined) => (id ? entries.get(id) : undefined), [entries]);
  const apply = useCallback(
    <T extends EnrichmentDTO | null | undefined>(result: T): T => {
      const own = entry(result?.report_id);
      return result && own?.kind === "done" ? { ...result, ai_analysis: own.analysis } : result;
    },
    [entry],
  );

  return useMemo<AiComments>(() => {
    return {
      enabled: owner !== null,
      quota,
      available,
      serverLimit,
      entry,
      request,
      apply,
    };
  }, [owner, quota, available, serverLimit, entry, apply, request]);
}
