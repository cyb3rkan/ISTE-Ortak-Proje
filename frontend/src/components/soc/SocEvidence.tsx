/**
 * SOC report C (detection), D (infrastructure), E (threat context) and
 * F (observation timeline). A section renders only when the server sent data
 * for it. Values are untrusted provider data, rendered as text only.
 */
import { Panel } from "@/components/analyze/Panel";
import { NOISE_IS_NOT_A_VERDICT } from "@/lib/crowdsec";
import { toDisplayString } from "@/lib/safeRender";
import {
  abuseDetails,
  cveIds,
  infraFacts,
  mergedTags,
  openPorts,
  threatContext,
  timelineEvents,
  vtDetails,
} from "@/lib/socSignals";
import type { InfraFact } from "@/lib/socSignals";
import type { EnrichmentDTO } from "@/types/api";

import { Chip, countryLabel, formatWhen, SubHeading } from "./socUi";

const NF = new Intl.NumberFormat("tr-TR");

// Categorical engine-result colours (status-like; text labels always shown).
const VT_SEGMENTS = [
  { key: "malicious", label: "Malicious", color: "#f87171" },
  { key: "suspicious", label: "Suspicious", color: "#facc15" },
  { key: "harmless", label: "Harmless", color: "#4ade80" },
  { key: "undetected", label: "Undetected", color: "#64748b" },
] as const;

// ---------------------------------------------------------------------------
// C — detection
// ---------------------------------------------------------------------------

export function DetectionCard({ result }: { result: EnrichmentDTO }) {
  const vt = vtDetails(result);
  const abuse = abuseDetails(result);
  if (!vt && !abuse) return null;
  const vtTotal = vt ? vt.malicious + vt.suspicious + vt.harmless + vt.undetected : 0;

  return (
    <Panel title="Tespit ve itibar" icon="shield" note="motor dağılımı ve abuse kategorileri">
      <div className="grid gap-5 lg:grid-cols-2">
        {vt ? (
          <div className="min-w-0">
            <SubHeading>VirusTotal{vt.total != null ? ` · ${vt.total} motor` : ""}</SubHeading>
            <div
              role="img"
              aria-label={`VirusTotal motor dağılımı: ${vt.malicious} malicious, ${vt.suspicious} suspicious, ${vt.harmless} harmless, ${vt.undetected} undetected`}
              className="flex h-3 gap-0.5 overflow-hidden rounded-md bg-white/5"
            >
              {vtTotal > 0
                ? VT_SEGMENTS.map((seg) =>
                    vt[seg.key] > 0 ? (
                      <span key={seg.key} style={{ flexGrow: vt[seg.key], background: seg.color }} title={`${seg.label}: ${vt[seg.key]}`} />
                    ) : null,
                  )
                : null}
            </div>
            <ul lang="en" className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-300">
              {VT_SEGMENTS.map((seg) => (
                <li key={seg.key} className="inline-flex items-center gap-1.5">
                  <span aria-hidden="true" className="h-2.5 w-2.5 rounded-sm" style={{ background: seg.color }} />
                  {seg.label} <b className="font-semibold text-slate-100">{vt[seg.key]}</b>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-xs text-slate-400">
              {vt.reputation != null ? (
                <>
                  Topluluk itibarı{" "}
                  <b className={vt.reputation < 0 ? "text-red-300" : "text-slate-200"}>
                    {vt.reputation < 0 ? `−${Math.abs(vt.reputation)}` : vt.reputation}
                  </b>
                </>
              ) : null}
              {vt.reputation != null && vt.lastAnalysis != null ? " · " : null}
              {vt.lastAnalysis != null ? `son analiz ${formatWhen(vt.lastAnalysis)}` : null}
            </p>
          </div>
        ) : null}

        {abuse ? (
          <div className="min-w-0">
            <SubHeading>AbuseIPDB</SubHeading>
            <p className="flex flex-wrap items-baseline gap-x-2 text-sm text-slate-400">
              {abuse.score != null ? <span className="text-3xl font-semibold text-slate-50">%{abuse.score}</span> : null}
              <span>
                abuse güveni
                {abuse.reports != null ? ` · ${NF.format(abuse.reports)} rapor` : ""}
                {abuse.users != null ? ` · ${NF.format(abuse.users)} farklı raporlayan` : ""}
              </span>
            </p>
            {abuse.categories.length ? (
              <ul lang="en" className="mt-2.5 flex flex-wrap gap-1.5" aria-label="Rapor kategorileri">
                {abuse.categories.map((c) => (
                  <li key={c.id}>
                    <Chip title={`AbuseIPDB kategori #${c.id}`}>{c.name}</Chip>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}
      </div>

      {abuse?.recent.length ? (
        <div className="mt-5">
          <SubHeading>Son raporlar</SubHeading>
          <div className="-mx-1 overflow-x-auto px-1">
            <table className="w-full min-w-[420px] border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-indigo-300/[0.12] text-left text-[11px] text-slate-400">
                  <th scope="col" className="py-1.5 pr-3 font-semibold">Zaman</th>
                  <th scope="col" className="py-1.5 pr-3 font-semibold">Kategoriler</th>
                  <th scope="col" className="py-1.5 font-semibold">Raporlayan ülke</th>
                </tr>
              </thead>
              <tbody>
                {abuse.recent.map((r, i) => (
                  <tr key={`${r.at}-${i}`} className="border-b border-indigo-300/[0.06] last:border-0">
                    <td className="whitespace-nowrap py-1.5 pr-3 text-slate-300">{formatWhen(r.at)}</td>
                    <td lang="en" className="py-1.5 pr-3 text-slate-200">{r.categories.join(", ") || "—"}</td>
                    <td className="py-1.5 text-slate-300">{r.country ? countryLabel(r.country) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-1.5 text-[11.5px] text-slate-500">Rapor yorumları serbest metin olduğu için gösterilmez.</p>
        </div>
      ) : null}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// D — infrastructure
// ---------------------------------------------------------------------------

function FactValue({ fact }: { fact: InfraFact }) {
  const mono = ["asn", "hostnames", "domains", "resolved_ip"].includes(fact.key);
  return (
    <dd className="min-w-0">
      <ul className="space-y-0.5">
        {fact.values.map((v) => (
          <li key={v.value} className="flex flex-wrap items-baseline gap-x-2">
            <span className={`break-all text-slate-100 ${mono ? "font-mono text-[12.5px]" : ""}`}>
              {fact.key === "country" ? countryLabel(v.value) : toDisplayString(v.value)}
            </span>
            <span className="text-[11px] text-slate-500">{v.sources.join(" · ")}</span>
          </li>
        ))}
      </ul>
      {fact.status === "agree" ? (
        <p className="text-[11px] text-green-300">✓ {new Set(fact.values.flatMap((v) => v.sources)).size} kaynak aynı</p>
      ) : null}
      {fact.status === "differ" ? (
        <p className="text-[11px] text-orange-300">! Kaynaklar farklı bildiriyor — hosting değişimi veya anycast olabilir</p>
      ) : null}
    </dd>
  );
}

export function InfrastructureCard({ result }: { result: EnrichmentDTO }) {
  const facts = infraFacts(result);
  const ports = openPorts(result);
  const cves = cveIds(result);
  if (!facts.length && !ports.length && !cves.length) return null;

  return (
    <Panel title="Altyapı profili" icon="cache" note="kaynaklar arası tutarlılık kontrolüyle">
      <div className="grid gap-5 lg:grid-cols-2">
        {facts.length ? (
          <dl className="grid grid-cols-[minmax(96px,auto)_minmax(0,1fr)] gap-x-4 gap-y-2.5 text-[13px]">
            {facts.map((fact) => (
              <div key={fact.key} className="contents" data-testid="infra-fact" data-key={fact.key} data-status={fact.status}>
                <dt className="text-slate-400">{fact.label}</dt>
                <FactValue fact={fact} />
              </div>
            ))}
          </dl>
        ) : null}

        <div className="min-w-0 space-y-4">
          {ports.length ? (
            <div>
              <SubHeading>Açık portlar · Shodan</SubHeading>
              <table className="w-full border-collapse text-[13px]">
                <thead>
                  <tr className="border-b border-indigo-300/[0.12] text-left text-[11px] text-slate-400">
                    <th scope="col" className="py-1.5 pr-3 font-semibold">Port</th>
                    <th scope="col" className="py-1.5 pr-3 font-semibold">Servis</th>
                    <th scope="col" className="py-1.5 font-semibold">Not</th>
                  </tr>
                </thead>
                <tbody>
                  {ports.map((p) => (
                    <tr key={`${p.port}/${p.transport ?? ""}`} className="border-b border-indigo-300/[0.06] last:border-0">
                      <td className="whitespace-nowrap py-1.5 pr-3 font-mono text-indigo-100">
                        {p.port}
                        {p.transport ? `/${p.transport}` : ""}
                      </td>
                      <td className="py-1.5 pr-3 text-slate-200">
                        {p.service ? toDisplayString(p.service) : p.known ?? "—"}
                        {p.service && p.known ? <span className="ml-1.5 text-[11px] text-slate-500">{p.known}</span> : null}
                      </td>
                      <td className="py-1.5 text-[12px] text-orange-200">{p.note ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}

          {cves.length ? (
            <div>
              <SubHeading>Zafiyetler ({cves.length})</SubHeading>
              <ul className="flex flex-wrap gap-1.5">
                {cves.map((id) => (
                  <li key={id}>
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-block rounded-md border border-red-400/35 px-2 py-0.5 font-mono text-xs text-red-200 hover:bg-red-500/10"
                    >
                      {id} <span aria-hidden="true">↗</span>
                    </a>
                  </li>
                ))}
              </ul>
              <p className="mt-1.5 text-[11.5px] text-slate-500">Shodan'ın banner eşleşmesi; servisin gerçekten etkilendiğini yerelde doğrulayın.</p>
            </div>
          ) : null}
        </div>
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// E — threat context
// ---------------------------------------------------------------------------

const yesNo = (v: boolean | null): string | null => (v == null ? null : v ? "evet" : "hayır");

export function ThreatContextCard({ result }: { result: EnrichmentDTO }) {
  const { crowdsec: cs, greynoise: gn, otx } = threatContext(result);
  const tags = mergedTags(result);
  const otxHasData = otx && (otx.pulses != null || otx.malwareFamilies.length || otx.industries.length || otx.pulseRefs.length);
  if (!cs && !gn && !otxHasData && !tags.length) return null;

  const csRows: Array<[string, string | null]> = cs
    ? [
        ["İtibar", cs.reputation],
        ["Güven", cs.confidence],
        ["Bilinen zararsız servis", cs.falsePositives.join(", ") || null],
        ["Skorlar (0–5)", cs.scores],
        ["Proxy veya VPN", yesNo(cs.proxyOrVpn) ?? "bilinmiyor"],
        ["Sınıflandırma", cs.classifications.join(", ") || null],
      ]
    : [];

  const gnRows: Array<[string, string | null]> = gn
    ? [
        ["Sınıflandırma", gn.classification],
        ["Actor", gn.actor],
        ["Kategori", gn.category],
        ["Internet taraması (noise)", yesNo(gn.noise)],
        ["Bilinen iyi servis (RIOT)", yesNo(gn.riot)],
        ["Tor", yesNo(gn.tor)],
        ["VPN", yesNo(gn.vpn)],
      ]
    : [];

  return (
    <Panel title="Tehdit bağlamı" icon="report" note="kim, ne amaçla, hangi kampanyalarda?">
      <div className="grid gap-5 lg:grid-cols-2">
        {cs ? (
          <div className="min-w-0" data-testid="crowdsec-context">
            <SubHeading>CrowdSec</SubHeading>
            <dl className="grid grid-cols-[minmax(120px,auto)_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[13px]">
              {csRows
                .filter(([, v]) => v != null)
                .map(([label, value]) => (
                  <div key={label} className="contents">
                    <dt className="text-slate-400">{label}</dt>
                    <dd className="min-w-0 break-words text-slate-100">{toDisplayString(value)}</dd>
                  </div>
                ))}
            </dl>
            {cs.behaviors.length ? (
              <>
                <p className="mt-2.5 text-[13px] text-slate-400">Görülen davranışlar</p>
                <ul lang="en" className="mt-1.5 flex flex-wrap gap-1.5">
                  {cs.behaviors.map((b) => (
                    <li key={b}>
                      <Chip>{b}</Chip>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
            {/* Apart from the reputation: noise says how loud the IP is, not that it is malicious. */}
            <p
              data-testid="crowdsec-noise"
              className="mt-3 rounded-lg border border-indigo-300/15 bg-white/[0.02] px-3 py-2 text-[12.5px] text-slate-300"
            >
              Arka plan gürültüsü:{" "}
              <b className="font-semibold text-slate-100">
                {toDisplayString(cs.noise ?? "bilinmiyor")}
                {cs.noiseScore != null ? ` (${cs.noiseScore}/10)` : ""}
              </b>
              <span className="mt-0.5 block text-[11.5px] text-slate-500">
                İnternet genelindeki, hedef seçmeyen etkinliğin yoğunluğu; {NOISE_IS_NOT_A_VERDICT}.
              </span>
            </p>
          </div>
        ) : null}

        {gn ? (
          <div className="min-w-0">
            <SubHeading>GreyNoise</SubHeading>
            <dl className="grid grid-cols-[minmax(120px,auto)_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[13px]">
              {gnRows
                .filter(([, v]) => v != null)
                .map(([label, value]) => (
                  <div key={label} className="contents">
                    <dt className="text-slate-400">{label}</dt>
                    <dd className="min-w-0 break-words text-slate-100">{toDisplayString(value)}</dd>
                  </div>
                ))}
            </dl>
            {gn.tags.length ? (
              <ul lang="en" className="mt-2.5 flex flex-wrap gap-1.5">
                {gn.tags.map((t) => (
                  <li key={t}>
                    <Chip>{t}</Chip>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}

        {otxHasData && otx ? (
          <div className="min-w-0">
            <SubHeading>AlienVault OTX{otx.pulses != null ? ` · ${NF.format(otx.pulses)} pulse` : ""}</SubHeading>
            <dl className="grid grid-cols-[minmax(120px,auto)_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[13px]">
              {otx.malwareFamilies.length ? (
                <div className="contents">
                  <dt className="text-slate-400">Malware family</dt>
                  <dd lang="en" className="min-w-0 break-words text-slate-100">{otx.malwareFamilies.join(", ")}</dd>
                </div>
              ) : null}
              {otx.industries.length ? (
                <div className="contents">
                  <dt className="text-slate-400">Hedef sektör</dt>
                  <dd lang="en" className="min-w-0 break-words text-slate-100">{otx.industries.join(", ")}</dd>
                </div>
              ) : null}
            </dl>
            {otx.pulseRefs.length ? (
              <div className="mt-3">
                <SubHeading>Öne çıkan pulse'lar</SubHeading>
                <ul className="list-disc space-y-1 pl-5 text-[13px] text-slate-200">
                  {otx.pulseRefs.map((p, i) => (
                    <li key={`${p.name}-${i}`} className="break-words">
                      {p.name}
                      {p.author ? <span className="ml-2 text-[11px] text-slate-500">{p.author}</span> : null}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>

      {tags.length ? (
        <div className="mt-5">
          <SubHeading>Birleşik etiketler</SubHeading>
          <ul lang="en" className="flex flex-wrap gap-1.5">
            {tags.map((t) => (
              <li key={t.tag}>
                <Chip title={t.sources.join(", ")}>
                  {t.tag}
                  {t.sources.length > 1 ? <b className="font-semibold text-white">×{t.sources.length}</b> : null}
                </Chip>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// F — observation timeline
// ---------------------------------------------------------------------------

export function ObservationTimeline({ result }: { result: EnrichmentDTO }) {
  const events = timelineEvents(result);
  if (!events.some((e) => e.kind !== "analysis")) return null;
  return (
    <Panel title="Gözlem zaman çizelgesi" icon="batch" note="tüm kaynakların tarihleri, eskiden yeniye">
      <ol className="relative grid gap-3 sm:grid-flow-col sm:auto-cols-fr sm:gap-2">
        <span aria-hidden="true" className="absolute left-0 right-0 top-[7px] hidden h-0.5 bg-[linear-gradient(90deg,rgb(165_180_252/0.15),rgb(165_180_252/0.5))] sm:block" />
        {events.map((e, i) => (
          <li key={`${e.kind}-${e.at}-${i}`} data-label={e.label} className="relative flex items-start gap-2.5 sm:block sm:text-center">
            <span
              aria-hidden="true"
              className={`relative z-10 mt-0.5 block h-3.5 w-3.5 shrink-0 rounded-full border-[3px] border-[#14142c] sm:mx-auto sm:mt-0 ${
                e.kind === "analysis" ? "bg-cyan-300" : e.kind === "report" || e.kind === "last" ? "bg-orange-300" : "bg-indigo-400"
              }`}
            />
            <span className="block min-w-0 sm:mt-2">
              <b className="block text-[12.5px] font-semibold text-slate-100">{formatWhen(e.at)}</b>
              <span className="block text-[11.5px] text-slate-300">{e.label}</span>
              <span className="block text-[11px] text-slate-500">{e.source}</span>
            </span>
          </li>
        ))}
      </ol>
    </Panel>
  );
}
