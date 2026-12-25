import { useEffect, useId, useRef, useState } from "react";

import { Icon } from "@/components/common/Icon";

import { detectIocKind, IOC_KIND_LABEL } from "@/lib/iocKind";
import { IOC_TYPES } from "@/types/api";
import type { EnrichRequest, IocType } from "@/types/api";

const MAX_IOC_LEN = 2048;

/** Harmless, well-known samples (EICAR is the anti-virus test file's MD5). */
const EXAMPLES: ReadonlyArray<{ tag: string; value: string; short?: string }> = [
  { tag: "IP", value: "8.8.8.8" },
  { tag: "DOMAIN", value: "example.com" },
  { tag: "URL", value: "https://example.com/login" },
  { tag: "HASH", value: "44d88612fea8a8f36de82e1278abb02f", short: "44d88612…abb02f" },
  { tag: "E-POSTA", value: "user@example.com" },
];

type ReportFormat = NonNullable<EnrichRequest["save_report_format"]>;

const REPORT_OPTIONS: ReadonlyArray<{ value: ReportFormat | ""; label: string }> = [
  { value: "", label: "Kaydetme" },
  { value: "json", label: "JSON" },
  { value: "markdown", label: "Markdown" },
];

interface EnrichFormProps {
  onSubmit: (payload: EnrichRequest) => void;
  submitting: boolean;
  /** Analysis not allowed right now (e.g. no verified provider key). */
  disabled?: boolean;
  /** Id of the element that explains why the form is disabled. */
  disabledReasonId?: string;
  /** Pre-filled indicator (e.g. from the command palette). */
  initialIoc?: string;
  /** Called with the raw input whenever it changes (typing or an example). */
  onIocChange?: (value: string) => void;
  /**
   * One search row for the page with a result: type, report and cache move
   * into an "Seçenekler" menu and the example chips are left out.
   */
  compact?: boolean;
}

/** Client-side korumaları içeren tekli IOC analiz formu. */
export function EnrichForm({
  onSubmit,
  submitting,
  disabled = false,
  disabledReasonId,
  initialIoc = "",
  onIocChange,
  compact = false,
}: EnrichFormProps) {
  const [ioc, setIocState] = useState(initialIoc);
  const inputRef = useRef<HTMLInputElement>(null);
  const setIoc = (value: string) => {
    setIocState(value);
    onIocChange?.(value);
  };
  const [iocType, setIocType] = useState<IocType>("auto");
  const [useCache, setUseCache] = useState(true);
  const [reportFormat, setReportFormat] = useState<ReportFormat | "">("");
  const [validationError, setValidationError] = useState<string | null>(null);

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (disabled) return; // e.g. Enter in the input while the button is disabled
    const trimmed = ioc.trim();
    if (!trimmed) {
      setValidationError("Lütfen bir IOC değeri girin.");
      return;
    }
    if (trimmed.length > MAX_IOC_LEN) {
      setValidationError(`IOC en fazla ${MAX_IOC_LEN} karakter olabilir.`);
      return;
    }
    setValidationError(null);
    onSubmit({
      ioc: trimmed,
      ioc_type: iocType,
      use_cache: useCache,
      // Only sent when chosen, so the default request is unchanged.
      ...(reportFormat ? { save_report_format: reportFormat } : {}),
    });
  }

  const optionsChanged = iocType !== "auto" || !useCache || reportFormat !== "";

  const searchField = (
    <div className="gradient-border flex min-w-0 flex-1 basis-full items-center gap-3 sm:basis-0 rounded-2xl bg-[linear-gradient(180deg,rgb(50_50_100/0.42),rgb(24_24_50/0.3))] px-4 shadow-[0_0_0_5px_rgb(99_102_241/0.07),0_10px_34px_rgb(0_0_0/0.3)] focus-within:shadow-[0_0_0_5px_rgb(99_102_241/0.2),0_10px_34px_rgb(0_0_0/0.3)]">
      <Icon name="search" className="h-5 w-5 shrink-0 text-indigo-300" />
      <input
        id="ioc-input"
        name="ioc"
        type="text"
        value={ioc}
        ref={inputRef}
        onChange={(e) => setIoc(e.target.value)}
        maxLength={MAX_IOC_LEN}
        placeholder="8.8.8.8 · evil.example.com · https://… · hash · user@host"
        autoComplete="off"
        spellCheck={false}
        data-testid="enrich-ioc"
        className={`min-w-0 flex-1 bg-transparent font-mono text-[15px] text-slate-100 outline-hidden placeholder:font-sans placeholder:text-slate-500 ${compact ? "py-3" : "py-3.5"}`}
      />
      {iocType === "auto" && ioc.trim() ? <DetectedType value={ioc} short={compact} /> : null}
      <span className="kbd hidden sm:inline-flex">Enter</span>
    </div>
  );

  const fields = (
    <>
      <div>
        <label htmlFor="ioc-type" className="mb-1 block text-xs font-medium text-slate-400">
          Tür
        </label>
        <select
          id="ioc-type"
          value={iocType}
          onChange={(e) => setIocType(e.target.value as IocType)}
          data-testid="enrich-ioc-type"
          className="w-full rounded-md border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 outline-hidden focus:border-accent/60"
        >
          {IOC_TYPES.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
      </div>

      <div>
        <label htmlFor="report-format" className="mb-1 block text-xs font-medium text-slate-400">
          Rapor kaydet
        </label>
        <select
          id="report-format"
          value={reportFormat}
          onChange={(e) => setReportFormat(e.target.value as ReportFormat | "")}
          data-testid="enrich-report-format"
          className="w-full rounded-md border border-surface-border bg-surface px-3 py-2 text-sm text-slate-100 outline-hidden focus:border-accent/60"
        >
          {REPORT_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </div>

      <label className="flex items-center gap-2 pb-2 text-sm text-slate-300">
        <input
          type="checkbox"
          checked={useCache}
          onChange={(e) => setUseCache(e.target.checked)}
          className="h-4 w-4 rounded-sm border-surface-border bg-surface accent-accent"
        />
        Cache kullan
      </label>
    </>
  );

  const submit = (
    <button
      type="submit"
      disabled={submitting || disabled}
      aria-describedby={disabled && disabledReasonId ? disabledReasonId : undefined}
      data-testid="enrich-submit"
      className={`rounded-xl bg-[linear-gradient(135deg,#6366f1,#4f46e5)] px-5 text-sm font-semibold text-white shadow-[0_6px_20px_rgb(79_70_229/0.35)] transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50 ${compact ? "flex-1 py-3 sm:flex-none" : "ml-auto shrink-0 py-2.5"}`}
    >
      {submitting ? "Analiz ediliyor…" : "Analiz Et"}
    </button>
  );

  const error = validationError ? (
    <p role="alert" className="text-sm text-risk-critical">
      {validationError}
    </p>
  ) : null;

  if (compact) {
    return (
      <form onSubmit={handleSubmit} className="space-y-2" noValidate aria-label="IOC analizi">
        <label htmlFor="ioc-input" className="sr-only">
          IOC (indicator)
        </label>
        <div className="flex flex-wrap items-stretch gap-2 sm:flex-nowrap">
          {searchField}
          <OptionsMenu changed={optionsChanged}>{fields}</OptionsMenu>
          {submit}
        </div>
        {error}
      </form>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4" noValidate>
      <div>
        <label htmlFor="ioc-input" className="mb-1.5 block text-xs font-medium text-slate-300">
          IOC (indicator)
        </label>
        {searchField}
      </div>

      <div className="flex flex-wrap items-end gap-4">
        {fields}
        {submit}
      </div>

      <div className="flex flex-wrap items-center gap-2 text-[13px]">
        <span className="mr-1 text-slate-400">Örnekle dene:</span>
        {EXAMPLES.map((example) => (
          <button
            key={example.value}
            type="button"
            disabled={disabled}
            aria-label={`Örnek IOC: ${example.value}`}
            onClick={() => {
              setIoc(example.value);
              setValidationError(null);
              inputRef.current?.focus();
            }}
            className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-surface-border bg-white/[0.03] px-3 py-1 text-slate-300 transition hover:border-indigo-400/50 hover:bg-indigo-500/10 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <span lang="en" className="text-[10.5px] font-bold tracking-wider text-indigo-300">{example.tag}</span>
            <span className="truncate font-mono">{example.short ?? example.value}</span>
          </button>
        ))}
      </div>

      {error}
    </form>
  );
}

/**
 * "Seçenekler" disclosure of the compact form. Escape closes it and returns
 * focus to the button; a click outside closes it too.
 */
function OptionsMenu({ changed, children }: { changed: boolean; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const wrapper = useRef<HTMLDivElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  const panelId = useId();

  useEffect(() => {
    if (!open) return;
    function onPointer(event: MouseEvent) {
      if (wrapper.current && !wrapper.current.contains(event.target as Node)) setOpen(false);
    }
    function onKey(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpen(false);
        toggle.current?.focus();
      }
    }
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <div ref={wrapper} className="relative shrink-0">
      <button
        ref={toggle}
        type="button"
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={changed ? "Seçenekler (değiştirildi)" : "Seçenekler"}
        onClick={() => setOpen((v) => !v)}
        className={`flex h-full items-center gap-2 rounded-xl border px-3.5 text-sm transition ${
          open
            ? "border-indigo-400/50 bg-indigo-500/15 text-slate-100"
            : "border-surface-border bg-white/[0.03] text-slate-300 hover:border-indigo-400/40 hover:text-slate-100"
        }`}
      >
        <span aria-hidden="true">Seçenekler</span>
        {changed ? <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-indigo-300" /> : null}
        <Icon name="chevron" className={`h-3.5 w-3.5 transition-transform ${open ? "-rotate-90" : "rotate-90"}`} />
      </button>
      {open ? (
        <div
          id={panelId}
          className="absolute right-0 top-full z-30 mt-2 w-64 space-y-3 rounded-xl border border-white/10 bg-[#17173a]/95 p-4 shadow-[0_18px_50px_rgb(0_0_0/0.5)] backdrop-blur-xl"
        >
          {children}
        </div>
      ) : null}
    </div>
  );
}

/** Live, client-side type hint; the server still validates and decides. */
function DetectedType({ value, short = false }: { value: string; short?: boolean }) {
  const kind = detectIocKind(value);
  return (
    <span
      data-testid="detected-type"
      aria-live="polite"
      className={`hidden shrink-0 rounded-full border px-2.5 py-0.5 text-xs sm:inline-flex ${
        kind
          ? "border-indigo-400/35 bg-indigo-500/10 text-indigo-200"
          : "border-surface-border text-slate-400"
      }`}
    >
      {kind ? (short ? IOC_KIND_LABEL[kind] : `Algılanan tür: ${IOC_KIND_LABEL[kind]}`) : "Tür tanınmadı"}
    </span>
  );
}
