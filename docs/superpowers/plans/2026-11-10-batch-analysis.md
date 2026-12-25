# Toplu analiz iyileştirmeleri — Implementation Plan

> Executed inline (superpowers:executing-plans). Do not commit (not authorised).

**Spec:** `docs/superpowers/specs/2026-11-10-batch-analysis-design.md`

## Global Constraints
- Frontend only, no new dependencies; existing batch tests/e2e stay green unchanged.
- One textbox on the page; file input is hidden behind a labelled button.

## Review Focus
1. CSV formula injection (`=cmd|...`, `+`, `-`, `@`) in IOC or message cells.
2. Huge / binary file dropped → refused with a message, no freeze.
3. Defanged input submitted → refanged value sent, shown in preview.
4. Retry merges results without duplicating an IOC; validation errors not retried.
5. Clipboard unavailable (insecure context) → visible error, no crash.

### Task 1: `lib/iocExtract.ts`
`refang(text)`, `extractIocs(text): string[]`, `analyzeBatchLines(raw): BatchLine[]`;
`parseBatchInput` refangs each line. Tests `tests/ioc-extract.test.ts`.

### Task 2: `lib/batchExport.ts`
`batchToCsv(results, errors)`, `batchToJson(response)`, `csvCell(value)`; uses `downloadTextFile`.
Tests `tests/batch-export.test.ts`.

### Task 3: BatchForm tools, file, preview, coverage
Props add `keyState?`. Tests `tests/batch-form-tools.test.tsx`.

### Task 4: Summary bar, table selection/copy/export/retry, page merge
Tests `tests/batch-results-tools.test.tsx`.

### Task 5: Verify — `npm run test`, build, e2e, screenshots 1440/375/320.
