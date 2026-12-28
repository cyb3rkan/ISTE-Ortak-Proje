# Accuracy measurement

The accuracy of the risk levels was measured on 27 December 2026 with two blind
tests of 40 IOCs each. This page describes the method, the results and their
limits. For the scoring rules see the [Risk Scoring Model](risk-scoring.md).

Before reading the results:

- **The thresholds changed after the first test.** The first test's results
  belong to the old rules (`a9343b2`), the validation test's to the new rules
  (`0fdbed3`).
- **Both tests ran without GreyNoise data** (the key was rejected). The effect of
  CrowdSec, which later replaced it, has not been measured at all.
- The samples are small and the confidence intervals wide.

---

## 1. Method

"Blind" means that the answer key was written, and fixed by its SHA-256 digest,
before any IOC was run through the program. The labels came from published
sources. The validation test's method record states that VirusTotal, AbuseIPDB,
OTX, GreyNoise and Shodan were not consulted during selection; the first test's
record has no note on this. The pools were shuffled with a fixed seed. Indicators found in
the repository, its git history or the cache were excluded. No malicious address
was contacted.

| | First test | Validation test |
|---|---|---|
| Purpose | Measure the old rules | Try the new rules on unseen IOCs |
| Labels | 10 `LOW`, 10 `MEDIUM`, 10 `HIGH`, 10 `CRITICAL` | 20 malicious, 20 clean |
| "Malicious" on this page | The 20 IOCs labelled `HIGH` or `CRITICAL` | The 20 malicious ones |
| "Clean" on this page | The 10 IOCs labelled `LOW` | The 20 clean ones |
| Malicious sources | Vendor reports, official advisories, threat lists | Vendor posts, OpenPhish, PhishTank |
| Clean sources | Official IP, domain and file digest lists | Official lists of the same kind, cdnjs, winget |
| Answer key (SHA-256) | `4f07d77f…f444d9` | `8dac0dd7…2b40de09` |

The first test was run twice; no IOC changed level. The validation test used none
of the first test's IOCs.

The intervals are 95% Wilson confidence intervals.

---

## 2. Results

**Detection** is the share of malicious IOCs that reached the given level.
**False alarm** is the share of clean IOCs that reached the same level.

### `HIGH` and above

| Measure | First test (old rules) | Validation test (new rules) |
|---|---|---|
| Detection | 15/20 = 75% (53.1%–88.8%) | 16/20 = 80% (58.4%–91.9%) |
| False alarm | 0/10 = 0% (0.0%–27.8%) | 0/20 = 0% (0.0%–16.1%) |

### `MEDIUM` and above

| Measure | First test (old rules) | Validation test (new rules) |
|---|---|---|
| Detection | 17/20 = 85% (64.0%–94.8%) | 18/20 = 90% (69.9%–97.2%) |
| False alarm | 0/10 = 0% (0.0%–27.8%) | 0/20 = 0% (0.0%–16.1%) |

### Other measures

| Measure | First test | Validation test |
|---|---|---|
| Malicious called `LOW` | 3/20 = 15% (5.2%–36.0%) | 1/20 = 5% (0.9%–23.6%) |
| Malicious left `UNKNOWN` | 0/20 = 0% (0.0%–16.1%) | 1/20 = 5% (0.9%–23.6%) |
| Exact match on four levels | 19/40 = 47.5% (32.9%–62.5%) | not measured (two labels) |
| For comparison: "at least 5 VirusTotal engines" alone, detection | 17/20 = 85% (64.0%–94.8%) | 18/20 = 90% (69.9%–97.2%) |

Of the 10 IOCs labelled `MEDIUM` in the first test, 6 came out `LOW`, 3 `MEDIUM`
and 1 `HIGH`. They are not part of the detection and false alarm rates.

### Malicious IOCs that did not reach `HIGH`

| Test | Indicator | Result | VirusTotal |
|---|---|---|---|
| First | `144[.]91[.]98[.]162` | `LOW` | 1/92 |
| First | `201[.]58[.]151[.]47` | `LOW` | 2/92 |
| First | `hxxps://xxkren[.]hkg[.]bcebos[.]com/king134[.]bin` | `LOW` | 1/93 |
| First | `multirbx[.]foo` | `MEDIUM` | 9/92 |
| First | `hxxps://cdnbox7258[.]com/ue/c/Vp8d6FAo` | `MEDIUM` | 11/93 |
| Validation | a URL on `martystrophies[.]screenconnect[.]com` | `LOW` | 1/93 |
| Validation | a URL on `orders-amazon-com[.]advancedfences[.]com` | `MEDIUM` | 5/93 |
| Validation | `167[.]254[.]242[.]39` | `MEDIUM` | 7/92 |
| Validation | `1d5a933bd2…5f3a` (hash) | `UNKNOWN` | no record |

The providers hardly flagged the ones that came out `LOW`; no threshold change
would catch them.

---

## 3. What changed after the first test

Three rules were added (`0fdbed3`):

- Domain: 5–9 engines and at least 5 OTX pulses → score floor 60.
- Domain: at least 10 engines and at least 10 OTX pulses → score floor 85.
- URL: at least 10 engines → score floor 60 (45 before).

The validation test's recorded answers were scored with both sets of rules. At
`HIGH` and above the old rules caught 15/20 and the new ones 16/20; at `MEDIUM`
and above both caught 18/20. Neither raised a false alarm. A difference of one
IOC does not prove that the new rules are better.

On the first test's data the new rules catch 17/20 at `HIGH` and above. The rules
were written with that data in view, so this figure is optimistic and does not
count as a measurement of accuracy.

After the validation test, a `LOW` URL that VirusTotal has not judged became
`UNKNOWN`, as a hash already did. On the recorded data this turns 3 clean URLs
from `LOW` into `UNKNOWN` (3/20 = 15%, 5.2%–36.0%). The detection and false alarm
rates above do not change.

---

## 4. Limitations

- **Small samples.** Zero false alarms does not mean a true rate of zero: the
  upper bound in the validation test is 16.1%. The intervals of the two tests
  largely overlap; 75% against 80% is no evidence of an improvement.
- **The tests cannot be compared directly.** The IOCs, the labelling and the rules differ.
- **Missing providers.** GreyNoise answered for no IP (11 in the first test, 5 in
  the validation test). Shodan failed on 16 of 22 queries in the first test and on
  19 of 20 in the validation test.
- **CrowdSec was not measured.** Its weights are provisional.
- **Not better than a simple rule.** "At least 5 engines" caught more malicious IOCs
  than `HIGH` and above, and as many as `MEDIUM` and above, also without a false alarm.
- **`CRITICAL` is poorly separated.** None of the 10 IOCs labelled `CRITICAL` in the
  first test came out `CRITICAL` (9 `HIGH`, 1 `LOW`).
- **Disputed labels.** 5 labels in the first test and 3 in the validation test were
  marked as disputed before the run. Without them, detection at `HIGH` and above in
  the validation test is 16/18 (67.2%–96.9%).
- **Selection bias.** The malicious IOCs came from published reports and lists.
  Detection may be lower for threats nobody has reported yet. The clean ones come
  from well-known official sources and do not represent everyday traffic.
- **One point in time.** Provider answers change. The results belong to the test day.
