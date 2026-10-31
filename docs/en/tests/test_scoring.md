# test_scoring

## 1. Purpose

`ioc_enricher/tests/test_scoring.py` checks the deterministic scorer: provider
contributions, caps, hash floors, EICAR recognition, detection confidence and
URL calibration. Evidence semantics and accuracy cases are in
`test_scoring_evidence.py`, `test_scoring_accuracy.py` and `test_eicar.py`.
See [Risk Scoring](../scoring/risk-scoring.md).

---

## 2. Run

From the repository root, after the editable install:

```bash
python -m pytest ioc_enricher/tests/test_scoring.py -v
python -m pytest ioc_enricher/tests/test_scoring.py -k "HashModeFloor" -v
python -m pytest ioc_enricher/tests/test_scoring_evidence.py ioc_enricher/tests/test_scoring_accuracy.py -v
```

---

## 3. What is covered

`test_scoring.py` (41 test functions):

| Class | Checks |
|---|---|
| `TestRiskLevel` | Score → level thresholds |
| `TestRiskScorer` | Per-provider points and caps (VirusTotal 35, AbuseIPDB with Tor bonus, OTX tiers, Shodan ports/CVEs, GreyNoise malicious/RIOT, ZeroBounce), failed providers add 0, total capped at 100, reasons present |
| `TestHashModeFloor` | Strong / moderate VirusTotal floors, OTX corroboration, no spike from a weak single provider, IP path unaffected |
| `TestEicarRecognition` | Known EICAR hashes tagged, no alarmist reasons, hash types only |
| `TestDetectionConfidenceCalibration` | Benign IP stays low, strong evidence gives high confidence, sparse signals do not inflate it |
| `TestUrlScoringCalibration`, `TestUrlPhishingDownloadSignals`, `TestUrlBenignRegression` | URL shape limits, category and VirusTotal promotion, benign hosts, download/binary content signals |

Related files:

| File | Classes | Checks |
|---|---|---|
| `test_scoring_evidence.py` (30) | `TestUrlShapeAloneStaysLow`, `TestUrlhausFloorNeedsCorroboration`, `TestAllowlistKeepsProviderEvidence`, `TestProviderStatesStayDistinct`, `TestNoEvidenceIsNotClean`, `TestConflictingSourcesAreExplained`, `TestScoreConsistency` | Missing evidence is never a clean verdict; conflicting sources are explained |
| `test_scoring_accuracy.py` (29) | `TestCaseAGenericUrl`, `TestCaseBTorExit`, `TestEvidenceStatus`, `TestMitreEvidence`, `TestFallbackGuidance` | End-to-end accuracy cases |
| `test_eicar.py` (2) | `TestEicarRegistry` | Test-file registry |
| `tests/adapter/test_scoring_evidence_dto.py`, `test_scoring_explainability_dto.py` | — | The same fields in the web DTO |

Provider results are built in memory (`ProviderResult` objects); no network,
no keys.

---

## 4. Related

- [Risk Scoring](../scoring/risk-scoring.md)
- [Provider Overview](../providers/overview.md)
