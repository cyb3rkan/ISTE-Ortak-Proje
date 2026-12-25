# UI Redesign ("Komuta Merkezi") Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle the whole frontend into the approved A+D+E+G+H design (layered gradient, glass, gradient values, hover rail, command palette, verdict hero, AI side panel, terminal view, document report) without changing backend, API or app logic.

**Architecture:** Re-value the existing semantic Tailwind tokens and add a few global utilities (glass, gradient border, gradient text, fading dividers) so every page adopts the new look; then add small focused components (icons, hover rail, command palette, result workspace, report TOC) around the existing role-based `ReportView`, which stays the single source of report content.

**Tech Stack:** React 18, React Router 7, Tailwind CSS v4 (`@theme`), Vitest + Testing Library, Playwright; new: `@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono`.

**Spec:** `docs/superpowers/specs/2026-11-09-ui-redesign-design.md`

## Global Constraints

- No file under `ioc_enricher/`, `tests/` (backend) or `docker/` changes; no API call is added or changed.
- Keep every existing `data-testid`, accessible name and role used by tests: "IOC (indicator)" label, "Analiz Et", "Çıkış Yap", nav `aria-label="Primary"` (desktop, visible), mobile nav (5 links, ≥44 px), "Hesap bağlantıları" nav, banner contains "IOC Enricher" and the status badge.
- No external URL in CSS/JS (CSP `font-src 'self'`, `script-src 'self'`): fonts come from the npm packages.
- Palette: background layers `#2a2470` (top-left), `#0f3b4f` (top-right), `#1b1238` (bottom), base `#121228 → #0d0d1c → #0a0a14`; accent indigo `#818cf8`/`#6366f1`; glass fill `rgba(44,44,90,.30) → rgba(20,20,44,.20)`, blur 12px; gradient border `rgba(190,195,255,.30) → .06 → .02 → .14`.
- Gradient value colours by meaning: red = malicious detections, orange = high risk/abuse, yellow = suspicious/medium, green = clean/complete coverage, indigo = neutral/confidence/MITRE.
- Hover rail: collapsed 60 px, expanded 212 px, open delay 90 ms, width transition 220 ms `cubic-bezier(.2,.8,.2,1)`, opens on `:hover` and `:focus-within`, overlays content (no reflow), no animation under `prefers-reduced-motion`. Hidden below `md` (mobile bar unchanged).
- Text contrast ≥ 4.5:1 (WCAG AA); visible focus ring on every interactive element.
- Do not commit (the user has not asked for commits); leave changes in the working tree.

## Review Focus

1. Single-key shortcuts (`C`, `T`, `I`) pressed while typing in an input/textarea/select must do nothing — the IOC field must still receive the letter.
2. Arriving at `/analyze` from the command palette must start exactly one enrichment (React StrictMode double effects must not spend a second IOC unit), and none when the provider-key gate blocks.
3. Very long IOCs (URLs, SHA-256) must wrap inside the verdict hero and terminal view, never cause horizontal overflow at 375 px.
4. Touch devices have no hover: below `md` the rail must not render; keyboard users must be able to open the rail by tabbing into it.
5. `Ctrl+K` / `⌘+K` must open the palette from anywhere (including while the IOC input is focused) and `Esc` must close it and restore focus to where it was.

---

### Task 1: Theme foundation (tokens, fonts, glass utilities)

**Files:**
- Modify: `frontend/package.json` (add `@fontsource-variable/inter`, `@fontsource-variable/jetbrains-mono`)
- Modify: `frontend/src/main.tsx` (import the two font packages)
- Modify: `frontend/src/styles/globals.css`
- Modify: `frontend/src/components/common/Card.tsx` (use `glass` + fading header divider)
- Test: `frontend/tests/theme.test.ts`

**Interfaces:**
- Produces CSS utilities used by every later task: `glass`, `glass-strong`, `gradient-border`, `divider-fade`, `divider-fade-y`, `text-grad-red|orange|yellow|green|indigo`, `bar-grad-red|orange|yellow|green|indigo`, `kbd`, `app-backdrop` (body), `ring-focus`. Tokens keep their names (`surface`, `surface-raised`, `surface-border`, `accent`, `accent-muted`, `risk-*`) with new values; adds `--font-sans` (Inter Variable) and `--font-mono` (JetBrains Mono Variable).

- [ ] **Step 1: Write failing test** `tests/theme.test.ts` reading `src/styles/globals.css` from disk: asserts it defines each utility name above (`@utility glass`, …), `--font-sans` contains `"Inter Variable"`, contains `#2a2470` and `#0f3b4f`, contains `prefers-reduced-motion`, and contains no `http://`/`https://`.
- [ ] **Step 2: Run** `npx vitest run tests/theme.test.ts` — expect FAIL.
- [ ] **Step 3: Implement** tokens/utilities in `globals.css` (Tailwind v4 `@utility` blocks; gradient border via `::after` mask); `body` gets the layered background (`background-attachment: fixed`); install fonts with `npm install @fontsource-variable/inter @fontsource-variable/jetbrains-mono` and import them in `main.tsx`; `Card` uses `glass` and a `divider-fade` under the title.
- [ ] **Step 4: Run** `npx vitest run tests/theme.test.ts` then `npm run test` and `npm run build` — expect PASS; `grep -r "fonts.googleapis" dist` empty.

### Task 2: Icon set + hover rail sidebar

**Files:**
- Create: `frontend/src/components/common/Icon.tsx`
- Modify: `frontend/src/components/layout/Sidebar.tsx`
- Modify: `frontend/src/components/layout/AppShell.tsx` (rail slot 60 px, mobile bars unchanged)
- Test: `frontend/tests/hover-rail.test.tsx`

**Interfaces:**
- Produces `Icon({ name, className? }): JSX.Element` with `name: IconName` = `"dashboard" | "search" | "batch" | "providers" | "cache" | "key" | "user" | "shield" | "users" | "command" | "copy" | "terminal" | "sparkles" | "close" | "logout" | "report" | "chevron"`; SVG `aria-hidden="true"`, `stroke="currentColor"`, 24×24 viewBox.
- Sidebar keeps exported `ADMIN_NAV_ITEM`, `API_KEYS_NAV_ITEM`, `ACCOUNT_NAV_ITEM`, `MFA_NAV_ITEM` (each gains `icon: IconName`).

- [ ] **Step 1: Write failing tests:** "Primary" nav renders each item as a link whose accessible name is its label (e.g. `getByRole("link", { name: "Analiz" })`) and contains an `svg[aria-hidden="true"]`; the active link has `aria-current="page"`; the `<nav>` has `data-rail="collapsible"`; admin link only for `role: "admin"`; the brand text "IOC Enricher" is present in the rail.
- [ ] **Step 2: Run** `npx vitest run tests/hover-rail.test.tsx` — expect FAIL.
- [ ] **Step 3: Implement** rail per Global Constraints (labels hidden with opacity/translate, not `display:none`, so names stay accessible); AppShell reserves a 60 px slot and positions the rail absolutely inside it.
- [ ] **Step 4: Run** the test, `npm run test`, and `npx playwright test e2e/mobile-layout.spec.ts e2e/shell-scroll.spec.ts` — expect PASS.

### Task 3: Top bar + command palette (Ctrl/⌘+K)

**Files:**
- Create: `frontend/src/components/command/CommandPalette.tsx`
- Create: `frontend/src/hooks/useHotkeys.ts`
- Modify: `frontend/src/components/layout/Topbar.tsx` (search trigger button "Ara…" with `Ctrl K` hint; keep brand text, status badge, user, "Çıkış Yap")
- Modify: `frontend/src/components/layout/AppShell.tsx` (mount palette)
- Test: `frontend/tests/command-palette.test.tsx`

**Interfaces:**
- Produces `useHotkeys(bindings: Record<string, (e: KeyboardEvent) => void>, opts?: { allowInInputs?: string[] }): void` — keys like `"mod+k"`, `"c"`, `"t"`, `"i"`; single-letter bindings are ignored when the target is `input|textarea|select|[contenteditable]` unless listed in `allowInInputs`.
- Produces `CommandPalette({ open, onClose }): JSX.Element | null` and navigation state type `AnalyzeIntent = { ioc: string; autorun: true }` passed via `navigate("/analyze", { state: { intent } })`.

- [ ] **Step 1: Write failing tests:** `Ctrl+K` opens a `role="dialog"` named "Komut paleti" even while an input has focus; typing `185.220.101.1` + Enter navigates to `/analyze` with `state.intent = { ioc: "185.220.101.1", autorun: true }`; typing "api" lists "API Key'lerim" and Enter navigates to `/settings/api-keys`; `Esc` closes and restores focus to the previously focused element; pressing `t` inside a text input does not call a `t` binding (useHotkeys unit test).
- [ ] **Step 2: Run** `npx vitest run tests/command-palette.test.tsx` — expect FAIL.
- [ ] **Step 3: Implement**; palette lists the same pages as the rail (role-filtered), first row "Analiz et: <text>" when text is non-empty; focus trapped in dialog; `aria-activedescendant` for the highlighted row.
- [ ] **Step 4: Run** the test and `npm run test` — expect PASS.

### Task 4: Analyze page — Spotlight search + palette intent

**Files:**
- Modify: `frontend/src/pages/AnalyzePage.tsx`
- Modify: `frontend/src/components/enrich/EnrichForm.tsx` (large search-style input; optional `initialIoc?: string`; keep label "IOC (indicator)", testids, "Analiz Et")
- Test: `frontend/tests/analyze-intent.test.tsx`

**Interfaces:**
- Consumes `AnalyzeIntent` (Task 3), `useProviderKeyStatus().canAnalyze`.
- `EnrichForm` gains `initialIoc?: string`.

- [ ] **Step 1: Write failing tests:** rendering `/analyze` with `state.intent = { ioc: "8.8.8.8", autorun: true }` inside `<StrictMode>` with verified keys sends exactly one POST `/enrich` with `ioc: "8.8.8.8"` and pre-fills the input; with the gate blocked (no verified key) sends none and the input is pre-filled; the history state is cleared after use (reload does not re-run).
- [ ] **Step 2: Run** — expect FAIL.
- [ ] **Step 3: Implement** with a ref guard against StrictMode double effects; clear `location.state` via `navigate(".", { replace: true, state: null })`.
- [ ] **Step 4: Run** the test, `npm run test`, `npx playwright test e2e/app.spec.ts e2e/provider-key-gate.spec.ts` — expect PASS.

### Task 5: Result workspace — verdict hero, AI side panel, terminal view, shortcuts

**Files:**
- Create: `frontend/src/components/result/VerdictHero.tsx`
- Create: `frontend/src/components/result/AiSidePanel.tsx`
- Create: `frontend/src/components/result/TerminalView.tsx`
- Create: `frontend/src/components/result/ResultWorkspace.tsx`
- Create: `frontend/src/components/result/verdictText.ts`
- Modify: `frontend/src/pages/AnalyzePage.tsx` (render `ResultWorkspace` instead of `EnrichmentResult` directly)
- Test: `frontend/tests/result-workspace.test.tsx`

**Interfaces:**
- Consumes `EnrichmentDTO`, `ReportAudience`, `ReportView` (unchanged, still renders all role-based content inside the workspace), `useHotkeys` (Task 3), `Icon` (Task 2).
- Produces `verdictSentence(result: EnrichmentDTO): string` — `ai_analysis.summary` when `ai_analysis.source === "ai"` and non-empty; else the first `risk.reasons` entry; else `"Bu IOC için yeterli kanıt bulunamadı."`; trimmed to 280 chars.
- Produces `ResultWorkspace({ result, audience, accountRoleLabel, isAdmin }): JSX.Element` with testids `verdict-hero`, `verdict-sentence`, `ai-side-panel`, `terminal-view`, `shortcut-bar`.

- [ ] **Step 1: Write failing tests:** hero shows IOC (wrapping, `break-all`), level label, score `NN` and `verdictSentence` for an AI and a non-AI fixture; AI panel lists `prioritized_recommendations` as a numbered list and closes with its "Paneli kapat" button and toggles with `i`; `t` toggles `terminal-view` (analyst audience only — everyday users never see it), rows `provider  status  summary` for each provider; `c` copies the IOC via `navigator.clipboard.writeText`; letters typed in an input do nothing; `ReportView` testids (`analyst-report` / `everyday-report`, `report-audience-notice`) still render.
- [ ] **Step 2: Run** — expect FAIL.
- [ ] **Step 3: Implement**; layout `xl:grid-cols-[1fr_300px]` with the AI panel sticky on the right, stacked below on narrower screens; score ring = conic gradient with `role="img"` and `aria-label="Risk skoru NN/100"`.
- [ ] **Step 4: Run** the test, `npm run test`, `npx playwright test e2e/report-roles.spec.ts e2e/score-explainability.spec.ts e2e/app.spec.ts` — expect PASS.

### Task 6: Gradient values and polish inside report components

**Files:**
- Modify: `frontend/src/components/enrich/RiskSummaryCard.tsx`, `frontend/src/components/enrich/ProviderResults.tsx`, `frontend/src/components/report/ProviderMetricCharts.tsx`, `frontend/src/components/risk/RiskGauge.tsx`, `frontend/src/components/report/EverydayReport.tsx`, `frontend/src/components/report/AnalystReport.tsx`, `frontend/src/components/batch/BatchSummary.tsx`, `frontend/src/components/batch/BatchResultsTable.tsx`
- Create: `frontend/src/lib/riskTone.ts`
- Test: `frontend/tests/risk-tone.test.ts`

**Interfaces:**
- Produces `riskTone(level: RiskLevel | string | null | undefined): "red" | "orange" | "yellow" | "green" | "indigo"` (CRITICAL→red, HIGH→orange, MEDIUM→yellow, LOW→green, else indigo) and `textGrad(tone)` / `barGrad(tone)` returning the Task 1 utility class names.

- [ ] **Step 1: Write failing test** for `riskTone` mapping (all five levels + unknown/null) and `textGrad("orange") === "text-grad-orange"`.
- [ ] **Step 2: Run** — expect FAIL.
- [ ] **Step 3: Implement** and apply the classes to headline numbers (score, confidence, detections, abuse score) and bars; no text/testid changes.
- [ ] **Step 4: Run** `npm run test` — expect PASS (all existing report tests unchanged).

### Task 7: Report page as a document (H)

**Files:**
- Modify: `frontend/src/pages/ReportPage.tsx`
- Create: `frontend/src/components/report/ReportToc.tsx`
- Modify: `frontend/src/components/report/AnalystReport.tsx`, `frontend/src/components/report/EverydayReport.tsx` (add stable section ids only)
- Test: `frontend/tests/report-toc.test.tsx`

**Interfaces:**
- Section ids: `rapor-ozet`, `rapor-risk`, `rapor-provider`, `rapor-mitre`, `rapor-ai`.
- Produces `ReportToc({ sections }: { sections: { id: string; label: string }[] })` rendering `nav aria-label="Rapor içindekiler"`.

- [ ] **Step 1: Write failing test:** on `/reports/:id` the TOC lists links to each present section (`href="#rapor-risk"` …) and every target id exists; the page keeps its existing testids/copy/download controls; print styles hide the rail/top bar (`@media print` in globals).
- [ ] **Step 2: Run** — expect FAIL.
- [ ] **Step 3: Implement** two-column layout (`lg:grid-cols-[200px_1fr]`, TOC sticky), document typography (max-width ~72ch).
- [ ] **Step 4: Run** the test and `npm run test` — expect PASS.

### Task 8: Remaining pages

**Files:**
- Modify: `frontend/src/pages/DashboardPage.tsx` (search-first hero opening the palette; status tiles with icons; remove the developer "Güvenlik Durumu" list → keep only user-relevant status)
- Modify: `frontend/src/pages/LoginPage.tsx`, `RegisterPage.tsx`, `VerifyEmailPage.tsx`, `ForgotPasswordPage.tsx`, `ResetPasswordPage.tsx` (centred glass card, brand mark), `components/auth/AuthFormParts.tsx` (input styling only)
- Modify: `frontend/src/pages/ApiKeysPage.tsx`, `AccountSettingsPage.tsx`, `MfaSettingsPage.tsx`, `AdminUsersPage.tsx`, `ProvidersPage.tsx`, `CachePage.tsx`, `BatchAnalyzePage.tsx`, `NotFoundPage.tsx`, `components/batch/*` (class-level restyle only)
- Test: existing suites (no copy/testid changes); `frontend/tests/dashboard.test.tsx` for the new hero

- [ ] **Step 1: Write failing test** `tests/dashboard.test.tsx`: dashboard shows a search button named "IOC ara (Ctrl K)" that opens the "Komut paleti" dialog; the developer text "Frontend bundle içinde hiçbir API key saklanmaz." is gone.
- [ ] **Step 2: Run** — expect FAIL.
- [ ] **Step 3: Implement** the dashboard and restyle the listed pages (classes only elsewhere).
- [ ] **Step 4: Run** `npm run test` and `npm run build` — expect PASS.

### Task 9: Verification

- [ ] **Step 1:** `npm run test`, `npm run build`, `npm run e2e` — all pass.
- [ ] **Step 2:** Backend untouched: `git status --short ioc_enricher tests docker` shows no new change from this plan; run the backend CI command once.
- [ ] **Step 3:** Screenshots (mocked API) of login, dashboard, analyze result (analyst + everyday), batch, report, api-keys at 1440, 1024 and 375 px; rail closed/open; review visually against mockup v4/v6.
- [ ] **Step 4:** Contrast check of body text, muted text and gradient values on glass (≥ 4.5:1); `grep -rE "https?://" dist/assets/*.css` shows no external URL.
