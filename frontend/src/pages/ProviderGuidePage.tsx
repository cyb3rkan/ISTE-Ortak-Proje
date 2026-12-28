/**
 * "Key nasıl alınır?" — `/settings/api-keys/guides/:providerId`.
 *
 * Written guide for getting an API key from the provider's own site. Steps
 * are shown only for providers with a verified guide (`lib/providerGuides`);
 * for the others nothing is guessed — the verified official API
 * documentation is linked and the page says the steps are not written yet.
 * IOC Enricher never creates accounts or keys at a provider.
 */

import type { ReactNode } from "react";
import { Link, useParams } from "react-router";

import { findProvider } from "@/lib/providerCatalog";
import { PROVIDER_GUIDES } from "@/lib/providerGuides";
import { NotFoundPage } from "./NotFoundPage";

const LINK = "text-accent underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-accent";

function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={LINK}>
      {children}
      <span className="sr-only"> (yeni sekmede açılır)</span>
    </a>
  );
}

export function ProviderGuidePage() {
  const { providerId } = useParams();
  const provider = findProvider(providerId);
  if (!provider) return <NotFoundPage />;
  const guide = PROVIDER_GUIDES[provider.id];

  return (
    <article className="max-w-3xl space-y-4" data-testid="provider-guide">
      <Link to="/settings/api-keys" className={`text-xs ${LINK}`}>
        ← API Key'lerim
      </Link>

      <header>
        <h1 className="text-xl font-bold text-slate-100">{provider.name} API key nasıl alınır?</h1>
        <p className="mt-1 text-sm text-slate-400">
          Bu rehber, key'i sağlayıcının kendi sitesinden almanız için yol gösterir. IOC Enricher sizin
          adınıza sağlayıcıda hesap açmaz veya key oluşturmaz.
        </p>
      </header>

      <section aria-labelledby="guide-links-title" className="rounded-lg border border-surface-border bg-surface-raised px-4 py-3">
        <h2 id="guide-links-title" className="text-sm font-semibold text-slate-200">Resmî bağlantılar</h2>
        <ul className="mt-2 space-y-1 text-sm">
          {guide?.links.map((link) => (
            <li key={link.href}>
              <ExternalLink href={link.href}>{link.label}</ExternalLink>
            </li>
          ))}
          <li>
            <ExternalLink href={provider.docsUrl}>Resmî API dokümantasyonu</ExternalLink>
          </li>
        </ul>
      </section>

      {guide ? (
        <section aria-labelledby="guide-steps-title" className="space-y-3">
          <h2 id="guide-steps-title" className="text-sm font-semibold text-slate-200">Adım adım</h2>
          {guide.quotaWarning ? (
            <p data-testid="guide-quota" className="rounded-xl border border-yellow-400/25 bg-yellow-400/[0.06] px-3 py-2 text-xs leading-relaxed text-yellow-100">
              {guide.quotaWarning}
            </p>
          ) : null}
          <ol aria-label="Adımlar" className="space-y-3" data-testid="provider-guide-steps">
            {guide.steps.map((step, index) => (
              <li key={step.title} className="rounded-lg border border-surface-border bg-surface-raised p-4">
                <h3 className="flex items-baseline gap-2 text-sm font-semibold text-slate-100">
                  <span className="font-mono text-accent" aria-hidden>{index + 1}.</span>
                  {step.title}
                </h3>
                <p className="mt-1 text-sm text-slate-300">{step.body}</p>
                {step.image ? (
                  <img src={step.image.src} alt={step.image.alt} loading="lazy"
                    className="mt-3 max-w-full rounded-md border border-surface-border" />
                ) : null}
              </li>
            ))}
          </ol>
          {guide.note ? <p className="text-xs text-slate-500">{guide.note}</p> : null}
        </section>
      ) : (
        <section className="rounded-lg border border-dashed border-slate-600 px-4 py-6 text-center" data-testid="provider-guide-missing">
          <h2 className="text-sm font-semibold text-slate-300">Adım adım rehber henüz hazır değil</h2>
          <p className="mx-auto mt-2 max-w-md text-xs text-slate-400">
            {provider.name} için key alma adımları, sağlayıcının resmî kaynaklarından doğrulandıktan sonra
            eklenecek. Şimdilik yukarıdaki resmî dokümantasyonu kullanabilirsiniz.
          </p>
        </section>
      )}

      <Link to="/settings/api-keys"
        className="inline-flex min-h-10 items-center rounded-xl px-4 py-2 text-sm font-semibold bg-[linear-gradient(135deg,#6366f1,#4f46e5)] text-white shadow-[0_6px_20px_rgb(79_70_229/0.3)] hover:brightness-110 transition">
        {provider.name} kartına dön
      </Link>
    </article>
  );
}
