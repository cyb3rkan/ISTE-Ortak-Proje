/** Small shared pieces of the SOC report sections. */
import { useState } from "react";
import type { ReactNode } from "react";

import type { BadgeTone, SourceVerdict } from "@/lib/socSignals";

export const VERDICT_CLASS: Readonly<Record<SourceVerdict, string>> = {
  malicious: "bg-red-500/15 text-red-200 ring-red-400/30",
  suspicious: "bg-yellow-500/15 text-yellow-100 ring-yellow-400/30",
  clean: "bg-green-500/15 text-green-200 ring-green-400/30",
  context: "bg-indigo-500/15 text-indigo-200 ring-indigo-400/30",
  no_data: "bg-slate-500/15 text-slate-300 ring-slate-400/20",
  failed: "bg-slate-500/15 text-slate-300 ring-slate-400/20",
  unsupported: "bg-slate-500/10 text-slate-400 ring-slate-400/15",
};

export const BADGE_CLASS: Readonly<Record<BadgeTone, string>> = {
  danger: "border-red-400/40 bg-red-500/10 text-red-200",
  warn: "border-orange-400/40 bg-orange-500/10 text-orange-200",
  info: "border-indigo-300/20 bg-white/[0.03] text-slate-300",
};

/** Uppercase sub-heading inside a section. */
export function SubHeading({ children }: { children: ReactNode }) {
  return <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">{children}</h3>;
}

export function Chip({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span title={title} className="inline-flex items-center gap-1 rounded-lg bg-indigo-500/15 px-2 py-0.5 text-xs text-indigo-100">
      {children}
    </span>
  );
}

interface CopyActionProps {
  /** Plain text to copy — never HTML. */
  value: string;
  /** Accessible name (stays the same while the visible text says "Kopyalandı"). */
  label: string;
  children: ReactNode;
  className?: string;
}

/** Copy button whose accessible name does not change with its feedback. */
export function CopyAction({ value, label, children, className = "" }: CopyActionProps) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard unavailable — nothing to do */
    }
  }
  return (
    <button
      type="button"
      aria-label={label}
      onClick={() => void copy()}
      className={`inline-flex items-center gap-1.5 rounded-lg border border-indigo-300/20 bg-white/[0.03] px-3 py-1.5 text-[12.5px] text-indigo-100 transition hover:border-indigo-400/50 hover:bg-indigo-500/10 ${className}`}
    >
      {copied ? "Kopyalandı" : children}
    </button>
  );
}

const DATE_ONLY = new Intl.DateTimeFormat("tr-TR", { dateStyle: "medium" });
const DATE_TIME = new Intl.DateTimeFormat("tr-TR", { dateStyle: "medium", timeStyle: "short" });

/** Date of a provider event; midnight-UTC values (date-only sources) show no time. */
export function formatWhen(ms: number): string {
  const d = new Date(ms);
  const dateOnly = d.getUTCHours() === 0 && d.getUTCMinutes() === 0 && d.getUTCSeconds() === 0;
  return (dateOnly ? DATE_ONLY : DATE_TIME).format(d);
}

const REGION = (() => {
  try {
    return new Intl.DisplayNames(["tr"], { type: "region" });
  } catch {
    return null;
  }
})();

/** "DE" → "Almanya (DE)"; unknown codes are shown as sent. */
export function countryLabel(code: string): string {
  if (!/^[A-Z]{2}$/.test(code) || !REGION) return code;
  try {
    const name = REGION.of(code);
    return name && name !== code ? `${name} (${code})` : code;
  } catch {
    return code;
  }
}
