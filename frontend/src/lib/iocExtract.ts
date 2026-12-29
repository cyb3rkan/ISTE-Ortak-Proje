/**
 * Indicators from free text (threat reports, logs, e-mails) and "defanged"
 * notation (hxxp://evil[.]com) — how SOC teams usually receive IOCs.
 * Client-side only; the server still validates every indicator.
 */
import { detectIocKind } from "@/lib/iocKind";
import type { IocKind } from "@/lib/iocKind";
import { isInternalTarget } from "@/lib/internalAddress";

/** "Domains" that are really file names (payload.exe, invoice.pdf). */
const FILE_EXTENSIONS: ReadonlySet<string> = new Set([
  "exe", "dll", "txt", "pdf", "zip", "rar", "7z", "js", "json", "png", "jpg", "jpeg", "gif",
  "log", "csv", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "ps1", "bat", "cmd", "sh", "py",
  "msi", "iso", "tmp", "dat", "bin", "html", "htm", "xml", "yml", "yaml", "md",
  "conf", "cfg", "ini", "sys", "evtx", "lnk", "vbs", "hta", "jar", "php", "asp", "aspx", "jsp", "css", "bak", "gz",
  "tar", "docm", "xlsm", "rtf", "psm1", "svg", "ico", "eml", "pcap", "service",
]);

/** Longer text is cut here, and the user is told; keeps a huge paste from freezing the page. */
const MAX_SCAN_CHARS = 2 * 1024 * 1024;
const MAX_INDICATOR_LEN = 2048;

/** A word of the text; an IP literal in brackets ("[2001:db8::1]:443") stays part of it. */
const TOKEN_RE = /(?:\[[0-9a-fA-F:.]{2,45}\]|[^\s,;|<>"'`()[\]{}“”‘’«»→])+/g;
/** A URL up to the next bracket; only an IPv6 host may be bracketed. */
const URL_RE = /https?:\/\/(?:\[[0-9a-f:.]*\])?[^[\]]*/i;
const NAME_PREFIX_RE = /^[A-Za-z][\w.-]{0,63}:(?=.)/;
const VERSION_KEY_RE = /ver(?:sion)?$/i;

/** Undo common defanging: hxxp, [.] (.) {.} [dot], [@] [at], [:], [://]. */
export function refang(text: string): string {
  return text
    .replace(/hxxp(s?)/gi, (_m, s: string) => `http${s.toLowerCase()}`)
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}/gi, ".")
    .replace(/\[@\]|\(@\)|\[at\]|\(at\)/gi, "@")
    .replace(/\[(:(?:\/\/)?)\]/g, "$1");
}

function looksLikeFileName(value: string): boolean {
  const ext = value.slice(value.lastIndexOf(".") + 1).toLowerCase();
  return FILE_EXTENSIONS.has(ext);
}

/** Log notation that would hide an indicator or look like one. */
function normalizeLog(text: string): string {
  return refang(text)
    // JSON-escaped slashes, and escaped line breaks around an address.
    .replace(/\\\//g, "/")
    .replace(/\\[rnt](?=[\d\\]|$)/g, " ")
    // FortiGate application, signature and version values ("HTTP.BROWSER").
    .replace(/\b(?:app|attack|virus|devname|osversion|version)="[^"\n]{0,512}"/gi, " ")
    // JSON field names ("source.ip":) have the shape of a domain.
    .replace(/"([\w.@-]{1,64})"\s{0,8}:(?=\s{0,8}(?:["\d[{-]|true|false|null))/g, (all, key: string) =>
      detectIocKind(key) === "domain" ? " " : all)
    // tcpdump/pf: "45.155.205.233.51544 > 10.0.0.5.22:"
    .replace(/\b((?:\d{1,3}\.){3}\d{1,3})\.\d{1,5}(?= ?>)/g, "$1")
    .replace(/(> ?(?:\d{1,3}\.){3}\d{1,3})\.\d{1,5}(?=[:\s]|$)/g, "$1");
}

/** Cuts `chars` off both ends (a loop: `/[.]+$/` is quadratic on a long run of dots). */
function trimChars(value: string, start: string, end: string): string {
  let from = 0;
  let to = value.length;
  while (from < to && start.includes(value[from])) from += 1;
  while (to > from && end.includes(value[to - 1])) to -= 1;
  return value.slice(from, to);
}

/** "1.2.3.4/443" names a port; "1.2.3.0/24" is a network, which is not an indicator. */
function isNetwork(ip: string, suffix: number): boolean {
  if (ip.includes(":")) return ip.endsWith("::") && suffix <= 128;
  if (suffix >= 32) return false;
  const n = ip.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);
  return n % 2 ** (32 - suffix) === 0;
}

/** The indicator without its port, or null when `value` is not one. */
function withoutPort(value: string): string | null {
  const port = /^(.+?)([:/#])(\d{1,5})$/.exec(value);
  if (!port) return null;
  const [, host, separator, digits] = port;
  const kind = detectIocKind(host);
  if (kind === "domain") return separator === ":" ? host : null;
  if (kind !== "ipv4" && kind !== "ipv6") return null;
  return separator === "/" && isNetwork(host, Number(digits)) ? null : host;
}

/** The indicator in a piece of a word: its port and an "outside:" prefix are dropped. */
function indicatorIn(piece: string): string | null {
  if (piece.length < 2 || piece.length > MAX_INDICATOR_LEN) return null;
  if (detectIocKind(piece)) return piece;
  let value = trimChars(piece, ".,:!?*_~#-", ".,:!?*_~#-\\");
  for (let i = 0; i < 3 && value; i += 1) {
    if (detectIocKind(value)) return value;
    const host = withoutPort(value);
    if (host) return host;
    const rest = value.replace(NAME_PREFIX_RE, "");
    if (rest === value) return null;
    value = rest;
  }
  return null;
}

/** Indicators in the "key=value&key=value" text of one word. */
function* indicatorsIn(text: string): Generator<string> {
  for (const part of text.split(/[[\]&]/)) {
    const pieces = part.split("=");
    for (let i = 0; i < pieces.length; i += 1) {
      if (i > 0 && VERSION_KEY_RE.test(pieces[i - 1].slice(-16))) continue;
      const found = indicatorIn(pieces[i]);
      // "source.ip=" is a field name, not a domain.
      const isKey = i < pieces.length - 1;
      if (found && !(isKey && detectIocKind(found) === "domain")) yield found;
    }
  }
}

function parsesAsUrl(value: string): boolean {
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

function* candidates(text: string): Generator<string> {
  for (const [word] of text.matchAll(TOKEN_RE)) {
    const url = URL_RE.exec(word);
    if (!url) {
      yield* indicatorsIn(word);
      continue;
    }
    yield* indicatorsIn(word.slice(0, url.index));
    const value = trimChars(url[0], "", ".,;!?");
    if (value.length <= MAX_INDICATOR_LEN && parsesAsUrl(value)) yield value;
    yield* indicatorsIn(word.slice(url.index + url[0].length));
  }
}

export interface Extraction {
  /** Refanged, de-duplicated, in order of appearance. */
  iocs: string[];
  /** Different internal or reserved addresses left out; the server refuses them. */
  skippedInternal: number;
  /** The text was too long; its end was not scanned. */
  truncated: boolean;
}

/** Every indicator in a log, report or e-mail, and what was left out. */
export function extractFromText(text: string): Extraction {
  const truncated = text.length > MAX_SCAN_CHARS;
  const seen = new Set<string>();
  const iocs: string[] = [];
  let skippedInternal = 0;
  for (const value of candidates(normalizeLog(truncated ? text.slice(0, MAX_SCAN_CHARS) : text))) {
    if (seen.has(value)) continue;
    seen.add(value);
    if (detectIocKind(value) === "domain" && looksLikeFileName(value)) continue;
    if (isInternalTarget(value)) skippedInternal += 1;
    else iocs.push(value);
  }
  return { iocs, skippedInternal, truncated };
}

export function extractIocs(text: string): string[] {
  return extractFromText(text).iocs;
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
