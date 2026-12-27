/**
 * Verdict hero (designs A + D): the decision first — score ring, level, the
 * indicator and one plain sentence — tinted by the risk colour. It is the
 * only place of the result workspace that shows and copies the indicator;
 * the page's actions sit in its toolbar.
 */
import type { ReactNode } from "react";

import { missingLabel, primaryMissing } from "@/lib/completion";
import { riskLabel, riskTone, textGrad } from "@/lib/riskTone";
import { revealInvisible } from "@/lib/safeRender";
import { consensus, sourceRows } from "@/lib/socSignals";
import { needsHumanReview, verdictLevel } from "@/lib/verdict";
import type { RiskTone } from "@/lib/riskTone";
import type { EnrichmentDTO } from "@/types/api";
import { verdictSentence } from "./verdictText";

const RING: Record<RiskTone, [string, string]> = {
  red: ["#f87171", "#ef4444"],
  orange: ["#fb923c", "#f97316"],
  yellow: ["#fde047", "#eab308"],
  green: ["#4ade80", "#22c55e"],
  indigo: ["#a5b4fc", "#6366f1"],
};

const GLOW: Record<RiskTone, string> = {
  red: "rgb(239 68 68 / 0.24)",
  orange: "rgb(249 115 22 / 0.24)",
  yellow: "rgb(234 179 8 / 0.2)",
  green: "rgb(34 197 94 / 0.18)",
  indigo: "rgb(99 102 241 / 0.22)",
};

const PILL: Record<RiskTone, string> = {
  red: "bg-red-500/15 text-red-200 ring-red-400/40",
  orange: "bg-orange-500/15 text-orange-200 ring-orange-400/40",
  yellow: "bg-yellow-500/15 text-yellow-100 ring-yellow-400/40",
  green: "bg-green-500/15 text-green-200 ring-green-400/40",
  indigo: "bg-indigo-500/15 text-indigo-200 ring-indigo-400/40",
};

function clampScore(score: unknown): number {
  const n = typeof score === "number" && Number.isFinite(score) ? score : 0;
  return Math.max(0, Math.min(100, Math.round(n)));
}

interface VerdictHeroProps {
  result: EnrichmentDTO;
  /** SOC view: also shows how many sources call it malicious. */
  analyst?: boolean;
  /** Action row under the verdict (copy, panels). */
  toolbar?: ReactNode;
}

export function VerdictHero({ result, analyst = false, toolbar }: VerdictHeroProps) {
  const level = verdictLevel(result.risk, result.completion);
  const tone = riskTone(level);
  // VirusTotal missing and nothing higher found: its state is the verdict label, not "Düşük risk".
  const vtMissing = level === "UNKNOWN" ? primaryMissing(result.completion) : null;
  const pillLabel = vtMissing ? missingLabel({ name: "VirusTotal", state: vtMissing }) : riskLabel(level);
  const pillClass = vtMissing === "failed" ? "bg-amber-500/15 text-amber-100 ring-amber-400/40" : PILL[tone];
  const review = needsHumanReview(result);
  const score = clampScore(result.risk.score);
  const [from, to] = RING[tone];
  const confidence = result.risk.detection_confidence;
  const coverage = result.risk.provider_coverage;
  const queried = coverage?.queried;
  const responded = coverage?.responded;
  const agreed = analyst ? consensus(sourceRows(result)) : null;

  return (
    <section className="glass p-5" data-testid="verdict-hero" aria-label="Analiz kararı">
      {/* The glow is clipped by its own layer so it can never widen the page. */}
      <div aria-hidden="true" className="pointer-events-none absolute inset-0 overflow-hidden rounded-[inherit]">
        <div
          className="absolute -right-16 -top-24 h-64 w-80"
          style={{ background: `radial-gradient(closest-side, ${GLOW[tone]}, transparent)` }}
        />
      </div>
      <div className="relative flex items-start gap-4 sm:items-center sm:gap-5">
        <div
          role="img"
          aria-label={`Risk skoru ${score}/100`}
          className="grid h-16 w-16 shrink-0 place-items-center rounded-full sm:h-24 sm:w-24"
          style={{
            background: `conic-gradient(from 200deg, ${from}55, ${from} ${score * 0.45}%, ${to} ${score}%, rgb(60 60 100 / 0.45) ${score}%)`,
            boxShadow: `0 0 26px ${GLOW[tone]}`,
          }}
        >
          <div className="grid h-[50px] w-[50px] place-items-center rounded-full bg-[radial-gradient(circle_at_50%_35%,#22224a,#15152c)] sm:h-[76px] sm:w-[76px]">
            <span className={`text-xl font-extrabold sm:text-3xl ${textGrad(tone)}`} aria-hidden="true">
              {score}
            </span>
          </div>
        </div>

        <div className="min-w-0 flex-1 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            {/* Invisible / bidi characters are shown as markers; copies stay raw. */}
            <span className="break-all font-mono text-lg font-semibold text-slate-50">{revealInvisible(result.ioc)}</span>
            <span lang="en" className="rounded-md bg-white/5 px-1.5 py-0.5 font-mono text-[11px] uppercase text-slate-300">
              {result.ioc_type}
            </span>
            <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ring-1 ${pillClass}`}>
              ● {pillLabel}
            </span>
            {review ? (
              <span
                data-testid="human-review-flag"
                className="inline-flex items-center gap-1 rounded-full bg-orange-500/15 px-2.5 py-0.5 text-xs font-semibold text-orange-200 ring-1 ring-orange-400/40"
              >
                <span aria-hidden="true">!</span> İnsan incelemesi gerekli
              </span>
            ) : null}
          </div>
          <p className="text-[15px] leading-relaxed text-slate-200" data-testid="verdict-sentence">
            {verdictSentence(result)}
          </p>
          <p className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-400">
            {typeof confidence === "number" && Number.isFinite(confidence) ? (
              <span>
                Güven <span className="font-semibold text-grad-indigo">%{Math.round(confidence * 100)}</span>
              </span>
            ) : null}
            {typeof queried === "number" && typeof responded === "number" ? (
              <span>
                Kapsam{" "}
                <span className={`font-semibold ${responded >= queried ? "text-grad-green" : "text-grad-yellow"}`}>
                  {responded}/{queried}
                </span>
              </span>
            ) : null}
            {agreed && agreed.answered > 0 ? (
              <span>
                Mutabakat{" "}
                <span className={`font-semibold ${agreed.malicious > 0 ? "text-red-300" : "text-slate-200"}`}>
                  {agreed.malicious}/{agreed.answered} malicious
                </span>
              </span>
            ) : null}
            <span>{result.providers.length} provider</span>
            {result.mitre.length > 0 ? <span>MITRE · {result.mitre.length} teknik</span> : null}
          </p>
        </div>
      </div>
      {toolbar ? (
        <>
          <div className="divider-fade relative mt-4" aria-hidden="true" />
          <div className="relative mt-3">{toolbar}</div>
        </>
      ) : null}
    </section>
  );
}
