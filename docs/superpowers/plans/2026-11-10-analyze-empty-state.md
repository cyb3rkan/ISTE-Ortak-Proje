# Analiz boş durumu — Implementation Plan

> Executed inline (superpowers:executing-plans). Do not commit (user has not authorised commits).

**Goal:** Analiz sayfası sonuç yokken 4 bloğu gösterir (spec'teki gibi).
**Spec:** `docs/superpowers/specs/2026-11-10-analyze-empty-state-design.md`
**Tech:** React 18, Tailwind v4, Vitest + Testing Library, Playwright.

## Global Constraints
- Frontend only. No new dependencies. Existing testids unchanged.
- sessionStorage key: `ioc-enricher:recent:v1:<username>`; max 8 entries; IOC ≤ 2048 chars.

## Review Focus
1. Corrupt / foreign sessionStorage content → ignored, no crash.
2. Logout or session loss → recent list gone for every user in this tab.
3. Example chip / recent click while analysis is disabled by the key gate → never sends a request.
4. Long IOC in the recent list → truncates, no horizontal overflow at 320 px.
5. Typing a private IP → hint still shows the type (the server keeps it local; no client change).

### Task 1: `lib/iocKind.ts` + catalog `supports`
- Create `detectIocKind(raw: string): IocKind | null`, `IOC_KIND_LABEL`, `groupOf(kind): IocGroup`.
- Modify `lib/providerCatalog.ts`: `supports: readonly IocGroup[]` per provider; `providersFor(group)`.
- Test `tests/ioc-kind.test.ts`: each kind incl. IPv6, 999.1.1.1 not IPv4, trims, empty → null;
  catalog matches backend support (VT/OTX hash yes; AbuseIPDB/GreyNoise IP only; ZeroBounce e-mail only).

### Task 2: `lib/recentAnalyses.ts` + logout clearing
- `readRecent(user)`, `pushRecent(user, entry)` (dedupe by IOC, newest first, cap 8),
  `clearRecent(user)`, `clearAllRecent()`; validates parsed data.
- `auth/AuthProvider.tsx` `goAnonymous` calls `clearAllRecent()`.
- Test `tests/recent-analyses.test.ts`: cap/dedupe/order, per-user isolation, corrupt JSON → [],
  wrong shapes filtered, clearAll removes only our keys; logout clears (AuthProvider).

### Task 3: Form hint + example chips
- `EnrichForm`: `data-testid="detected-type"` (aria-live polite) when input non-empty and type is auto;
  example chips (`aria-label="Örnek IOC: <value>"`) fill + focus the input; `onIocChange?(value)`.
- Test `tests/analyze-empty-state.test.tsx` (form part).

### Task 4: Cards + page wiring
- `components/analyze/RecentAnalysesCard.tsx`, `SourcesCard.tsx`, `RiskGuideCard.tsx`.
- `AnalyzePage`: shows the three cards when `!data && !loading`; pushes a recent entry when a
  result arrives; recent click runs `{ioc, ioc_type:"auto", use_cache:true}` only if `canAnalyze`.
- Tests (same file): sources follow detected type + manual tab, coverage text, key link;
  risk guide rows order Kritik→Düşük, action labels, collapsed by default, expands;
  recent list renders, click analyses, clear empties; cards hidden once a result exists.

### Task 5: Verify
- `npm run test`, `npm run build`, `npx playwright test`; screenshots 1440 / 375; ledger.
