# MITRE ATT&CK Mapping

## 1. Overview

`mitre/mapper.py` (`MITREMapper.map(ioc_type, provider_results)`) maps
provider signals to MITRE ATT&CK techniques with fixed, local rules — no
external API. A technique is emitted only when a provider signal
specifically supports it; generic reputation (a VirusTotal malicious count on
an IP, an AbuseIPDB confidence, an OTX pulse count) is **not** treated as
evidence of command and control or dynamic resolution.

Each entry carries `tactic`, `technique_id`, `technique_name`,
`description`, a `basis` and the `evidence` that triggered it. Techniques are
de-duplicated by id; the first supporting signal wins.

Tests: `ioc_enricher/tests/test_aggregator_mitre.py`.

---

## 2. Basis

| `basis` | Meaning | Example |
|---|---|---|
| `observed` | The provider directly observed the behaviour | CrowdSec engines saw the IP scanning |
| `reported` | Threat-intel reports or categories attribute it | AbuseIPDB brute-force reports, a VirusTotal C2 category |
| `contextual` | Infrastructure or exposure that *may* enable it | Tor exit node, exposed CVEs, leaked credentials |

---

## 3. Rules

| Signal | Provider | Technique | Tactic (as emitted) | Basis |
|---|---|---|---|---|
| Malicious detections on a **hash** | VirusTotal | T1204 User Execution | Execution | reported |
| Malicious detections on a **URL** | VirusTotal | T1566 Phishing | Initial Access | reported |
| Category with a C2 term | VirusTotal | T1071 Application Layer Protocol | Command and Control | reported |
| "dynamic dns" category on a **domain** | VirusTotal | T1568 Dynamic Resolution | Command and Control | contextual |
| Tor exit node | AbuseIPDB | T1090 Proxy | Command and Control | contextual |
| Report category 14 (Port Scan) | AbuseIPDB | T1595 Active Scanning | Reconnaissance | reported |
| Report category 18 (Brute-Force) or 22 (SSH) | AbuseIPDB | T1110 Brute Force | Credential Access | reported |
| Report category 21 (Web App Attack) | AbuseIPDB | T1190 Exploit Public-Facing Application | Initial Access | reported |
| CVE ids on the host | Shodan | T1190 Exploit Public-Facing Application | Initial Access | contextual |
| A `…:scan` behaviour, IP not vouched for | CrowdSec | T1595 Active Scanning | Reconnaissance | observed |
| Pulse name with a C2 term | AlienVault OTX | T1071 Application Layer Protocol | Command and Control | reported |
| Toxic address (abuse/spam, bot-created) | ZeroBounce | T1566 Phishing | Initial Access | contextual |

C2 terms (case-insensitive, whole words): `c2`, `c&c`, `cnc`,
`command and control`, `botnet`, `cobalt strike`, `beacon`.

Tactic names are the ones the mapper emits; each technique keeps one tactic.
ATT&CK files T1078 Valid Accounts under Stealth, Persistence, Privilege
Escalation and Initial Access (technique page version 3.0); the mapper uses
Initial Access because leaked credentials are a way in. Check tactic names
against the current ATT&CK matrix before reporting them onwards — ATT&CK
renames and moves tactics between versions.

---

## 4. Output

```json
{
  "tactic": "Command and Control",
  "technique_id": "T1090",
  "technique_name": "Proxy",
  "description": "IP is a Tor exit node / anonymisation proxy. … infrastructure context, not proof of malicious use.",
  "basis": "contextual",
  "evidence": "AbuseIPDB: Tor exit node."
}
```

The CLI prints the techniques under "MITRE ATT&CK"; the web API returns them
in `mitre[]`; the UI groups them by tactic and links to attack.mitre.org
(`rel="noopener noreferrer"`). On a cache hit the mapping is recomputed from
the cached provider data.

---

## 5. Limitations

- The mapping is heuristic analyst guidance, not a confirmed attribution of
  adversary behaviour; `contextual` entries in particular describe what
  infrastructure *could* enable.
- Only the signals in the table are used; providers that did not answer
  contribute nothing.
- Tactic labels come from a fixed table in code (see the note above).

---

## 6. Related

- [Enrichment Engine](enrichment-engine.md)
- [Provider Overview](../providers/overview.md)
- [Risk Scoring](../scoring/risk-scoring.md)
- [Test: test_aggregator_mitre](../tests/test_aggregator_mitre.md)
