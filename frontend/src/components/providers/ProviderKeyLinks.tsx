/**
 * Direct links to a provider's sign-up page and to the page with its API key,
 * with the tip and the free quota (`lib/providerGuides`). Shown on the card of
 * a provider without a key and in its "Key nasıl alınır?" guide.
 */

import type { ReactNode } from "react";

import type { ProviderGuide } from "@/lib/providerGuides";

interface ExternalLinkProps {
  href: string;
  className: string;
  children: ReactNode;
}

export function ExternalLink({ href, className, children }: ExternalLinkProps) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={className}>
      {children}
      <span className="sr-only"> (yeni sekmede açılır)</span>
    </a>
  );
}

interface GuideProps {
  guide: ProviderGuide;
}

const BUTTON =
  "inline-flex min-h-11 items-center justify-center rounded-xl border border-indigo-400/50 bg-indigo-500/20 px-4 text-sm font-semibold text-indigo-50 transition hover:bg-indigo-500/35 focus-visible:outline-2 focus-visible:outline-accent";

export function KeyAccess({ guide }: GuideProps) {
  return (
    <div data-testid="key-access" className="mb-3 rounded-xl border border-indigo-400/25 bg-indigo-500/[0.06] p-3 text-xs leading-relaxed text-slate-300">
      <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
        <ExternalLink href={guide.signupUrl} className={BUTTON}>1 · Hesap aç</ExternalLink>
        <ExternalLink href={guide.keyUrl} className={BUTTON}>2 · Key sayfasını aç</ExternalLink>
        <p className="min-w-0 text-slate-400 sm:flex-1 sm:basis-48">
          Giriş sayfası açılırsa giriş yapın, sonra 2. düğmeye yeniden basın.
        </p>
      </div>
      {guide.tip ? (
        <p data-testid="key-tip" className="mt-2">
          <b className="text-slate-100">İpucu:</b> {guide.tip}
        </p>
      ) : null}
      {guide.quota ? (
        <p data-testid="key-quota" className="mt-1">
          <b className="text-slate-100">Kota:</b> {guide.quota}
        </p>
      ) : null}
    </div>
  );
}

/** Once a key is saved: only a small link to the key page. */
export function KeyPageLink({ guide }: GuideProps) {
  return (
    <ExternalLink href={guide.keyUrl} className="text-indigo-300 hover:underline">
      Key sayfasını aç
    </ExternalLink>
  );
}
