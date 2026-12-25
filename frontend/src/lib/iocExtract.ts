/**
 * Indicators from free text (threat reports, logs, e-mails) and "defanged"
 * notation (hxxp://evil[.]com) — how SOC teams usually receive IOCs.
 * Client-side only; the server still validates every indicator.
 */
import { detectIocKind } from "@/lib/iocKind";
import type { IocKind } from "@/lib/iocKind";

/** "Domains" that are really file names (payload.exe, invoice.pdf). */
const FILE_EXTENSIONS: ReadonlySet<string> = new Set([
  "exe", "dll", "txt", "pdf", "zip", "rar", "7z", "js", "json", "png", "jpg", "jpeg", "gif",
  "log", "csv", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "ps1", "bat", "cmd", "sh", "py",
  "msi", "iso", "tmp", "dat", "bin", "html", "htm", "xml", "yml", "yaml", "md",
]);

const TOKEN_SPLIT = /[\s,;|<>"'`()[\]{}]+/;
const MAX_TOKENS = 20_000;

/** Undo common defanging: hxxp, [.] (.) {.} [dot], [@] [at], [:]. */
export function refang(text: string): string {
  return text
    .replace(/hxxp(s?)/gi, (_m, s: string) => `http${s.toLowerCase()}`)
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}/gi, ".")
    .replace(/\[@\]|\(@\)|\[at\]|\(at\)/gi, "@")
    .replace(/\[:\]/g, ":");
}

function looksLikeFileName(value: string): boolean {
  const ext = value.slice(value.lastIndexOf(".") + 1).toLowerCase();
  return FILE_EXTENSIONS.has(ext);
}

/** Every indicator in `text`, refanged, de-duplicated, in order of appearance. */
export function extractIocs(text: string): string[] {
  const seen = new Set<string>();
  const found: string[] = [];
  const tokens = refang(text).split(TOKEN_SPLIT).slice(0, MAX_TOKENS);
  for (const raw of tokens) {
    // Sentence punctuation around a token; a trailing ":" is kept (IPv6 "::").
    const token = raw.replace(/^[.,:;!?]+/, "").replace(/[.,;!?]+$/, "");
    if (!token || seen.has(token)) continue;
    const kind = detectIocKind(token);
    if (!kind || (kind === "domain" && looksLikeFileName(token))) continue;
    seen.add(token);
    found.push(token);
  }
  return found;
}

export interface BatchLine {
  /** Trimmed, refanged value — what is sent. */
  value: string;
  kind: IocKind | null;
  /** The line was defanged and has been corrected. */
  refanged: boolean;
  /** Same value as an earlier line; it is not sent twice. */
  duplicate: boolean;
}

/** Non-empty lines of the batch textarea with what will happen to each. */
export function analyzeBatchLines(raw: string): BatchLine[] {
  const seen = new Set<string>();
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => {
      const value = refang(line);
      const duplicate = seen.has(value);
      seen.add(value);
      return { value, kind: detectIocKind(value), refanged: value !== line, duplicate };
    });
}
