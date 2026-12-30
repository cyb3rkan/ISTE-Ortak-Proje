# AI Analysis

## 1. Overview

The AI layer (`core/analyzer.py`, class `AIAnalyzer`) is an optional narrative
on top of the deterministic result. It calls **Groq's** OpenAI-compatible
chat-completions HTTP API directly (no vendor SDK). There is no OpenAI or other
backend.

The narrative never changes the score, the level or the evidence: they are
computed by the deterministic scorer before the AI is called, and the model
reply is rejected as a whole if it does not match the expected schema.
`ioc_enricher/tests/test_ai_output_validation.py`
(`test_reply_cannot_change_score_or_evidence`,
`test_rejected_reply_never_reaches_the_result`) pins both rules.

---

## 2. When the AI layer runs

The entry points differ:

- **Web** (`/enrich`, `/enrich/batch`): Groq is **never called automatically**.
  The result carries the rule-based summary (`source: "deterministic"`). A
  signed-in `user` or `analyst` can press "Yapay zekâ yorumu al"; the request
  `POST /reports/{id}/ai-comment` writes one comment from the saved report,
  without asking the providers again and without changing the score. Daily
  limits apply per user and per server (defaults 10 and 40), and the system
  administrator can switch the feature off. `X-API-Key` clients cannot request
  comments. Contract:
  [Yapay zekâ yorumu](../../tr/security/accounts-api-contract.md#yapay-zekâ-yorumu)
  (Turkish).
- **CLI and Python API**: the layer runs automatically during `enrich()` when
  it is enabled, as in the table.

`GROQ_API_KEY` is one key for the whole server; users never enter a Groq key.

| Situation (CLI / Python API) | What the result contains | `ai_analysis` | `source` |
|---|---|---|---|
| AI disabled (no Groq key, or `AI_PROVIDER=disabled`) | No narrative at all | `null` | — |
| AI enabled, valid model reply | Model narrative | object | `"ai"` |
| AI enabled, no usable provider data (`evidence_status = insufficient_data`) | Deterministic analysis; **no Groq call is made** | object | `"deterministic"` |
| AI enabled, call fails (timeout, network, non-2xx, bad body) | Deterministic analysis; `audit_trail` records the attempted call | object | `"deterministic"` |
| AI enabled, reply rejected by validation | Deterministic analysis; rejected text is never shown or logged | object | `"deterministic"` |

`source` is `null` only for stored results that do not record their origin
(the mapper never guesses). The enrichment never fails because of the AI layer.

---

## 3. Data sent to Groq (third party)

Each AI comment requested on the web, and each CLI / Python enrichment with
usable provider data while the layer is enabled, sends one request to
`GROQ_BASE_URL` (HTTPS only; plain HTTP is refused). The prompt
contains:

- the **IOC value itself** and its type — at most 256 characters, phrases
  such as "ignore previous" or "system prompt" replaced by `[FILTERED]`, and
  embedded JSON-encoded (control and non-ASCII characters appear as JSON
  escapes); an e-mail address or internal hostname IOC is otherwise sent as
  is;
- the deterministic score, level, detection confidence, score reasons and an
  evidence summary (coverage, unavailable providers, floors, URL signals);
- per provider, an allow-listed set of facts (`_AI_PROVIDER_FIELDS`), for
  example VirusTotal counts and categories, AbuseIPDB confidence and Tor flag,
  Shodan ports and CVE ids;
- short provider texts (page titles, ISP/organisation names, OTX pulse names)
  **quoted as untrusted text**: cleaned, at most 120 characters each, and
  labelled in the prompt as data, never instructions.

With `REDACT_BEFORE_AI=true` (default) provider fields whose name is listed in
`REDACT_FIELDS` are replaced by `[REDACTED]` before sending. Independently of
that, string facts are cut to 64 characters and list/dict facts to 10 items
(constants in `core/analyzer.py`). Redaction does **not** apply to the IOC
value.

Not sent: API keys, raw provider payloads, abuse-report comments, service
banners. VirusTotal's `no_result_engines` and AbuseIPDB's `categories` are
currently not part of the AI view either.

Organisations that may not share investigation data with a third party should
keep the layer disabled (`AI_PROVIDER=disabled`).

---

## 4. Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AI_PROVIDER` | unset | `groq` or `disabled`. Unset (or any other value, e.g. a legacy `openai`) means: Groq is enabled when `GROQ_API_KEY` is set. |
| `GROQ_API_KEY` | empty | Groq key. Empty = AI off. Never logged or returned. |
| `GROQ_BASE_URL` | `https://api.groq.com/openai/v1` | Must be HTTPS. |
| `GROQ_MODEL` | `openai/gpt-oss-20b` | Model name (recorded in `audit_trail.model`). |
| `GROQ_MAX_TOKENS` | `3000` | Completion budget. A reply cut off at the limit is rejected and named in the log. Groq may count prompt and reply together against the per-minute token limit; a request larger than that gets HTTP 413. |
| `GROQ_TEMPERATURE` | `0.2` | Sampling temperature. |
| `GROQ_TIMEOUT_SECONDS` | `30` | Read timeout of the call (connect timeout 10 s). |
| `REDACT_BEFORE_AI` | `true` | Mask the fields named in `REDACT_FIELDS`. |
| `REDACT_FIELDS` | `email,token,api_key,apikey,groq_api_key,authorization,bearer,internal_ip,hostname,username,path` | Field names to mask. |
| `HUMAN_REVIEW_MIN` / `HUMAN_REVIEW_MAX` | `35` / `65` | Score band of the deterministic human-review rule. |

The per-field length limits above are fixed and have no setting; a
`REDACT_MAX_FIELD_LEN` left in an older `.env` has no effect.

```bash
# .env (fake value)
AI_PROVIDER=groq
GROQ_API_KEY=gsk_FAKE_EXAMPLE_KEY
```

### Enabling Groq

1. Create a key at [console.groq.com/keys](https://console.groq.com/keys).
2. Put it in the root `.env` only (`AI_PROVIDER=groq`, `GROQ_API_KEY=`). Never
   put it in the frontend: every `VITE_` value is public.
3. Restart the backend. With Docker:
   `docker compose --env-file .env -f docker/docker-compose.yml up -d --build backend`
4. Check `GET /api/v1/health`: `"ai_enabled": true` means a Groq key is
   configured. The response never contains the key, the model or the base URL.

An `OPENAI_API_KEY` in the environment is ignored.

---

## 5. Reply validation

The model must answer with a JSON object of the documented fields (`summary`,
`analyst_note`, `key_findings`, `recommendations`,
`prioritized_recommendations`, `why_malicious`, `why_benign`, `weak_signals`,
`tags`, `ai_confidence`, `requires_human_review`, `interpreted_fields`,
`skipped_fields`). Types,
lengths, list sizes and enumerated values are checked; for example priorities
must be `critical|high|medium|low` and weak-signal types
`weak_evidence|contradiction|single_source`, and a reply longer than 20 000
characters is refused. Anything else rejects the **whole** reply and the
deterministic analysis is used instead.

`requires_human_review`: the AI may add a review flag, it can never waive the
deterministic rule. The rule asks for review when there is no usable provider
data, or when the score lies in `HUMAN_REVIEW_MIN..HUMAN_REVIEW_MAX` without
strong evidence (known test files such as EICAR excepted).

---

## 6. API and UI presentation

`AIAnalysisDTO` (`web/schemas.py`) carries the narrative fields plus:

- `source`: `"ai"`, `"deterministic"` or `null` (see section 2);
- `audit_trail`: call metadata only — `model`, `fields_sent`,
  `fields_redacted`, `prompt_tokens`, `completion_tokens`, `latency_s`,
  `timestamp`. It may be present on a deterministic result (the call was made
  but its reply was not used). Prompts and completions are never returned.

The web UI titles a validated model reply "Yapay zekâ yorumu" and everything
else "Kural tabanlı özet".

The CLI terminal output labels model-written "why" lines as `(AI narrative)`.

---

## 7. Caching

The narrative is stored with the rest of the result. On a cache hit the score
is recomputed; a real AI narrative is kept as it is (no new Groq call), while a
deterministic one is rebuilt from the new score. Cache entries from before the
reply validation are discarded (cache schema version 2).

---

## 8. Limitations

- Quoted provider text can still mislead the narrative: prompt injection is
  narrowed (quoting, cleaning, length limits, schema validation), not
  prevented. Treat the narrative as a draft for an analyst, never as evidence.
- The model may phrase things wrongly even within the schema; the
  deterministic reasons and the provider panel are the evidence.
- The IOC value leaves the system when the layer is enabled (section 3).
- Narratives are in Turkish: the system prompt requires Turkish text with
  technical terms kept in English, and the deterministic fallback is Turkish
  too (`ioc_enricher/tests/test_ai_turkish.py`). The reply validation checks
  structure and limits, not the language.

---

## 9. Related

- [Enrichment Engine](enrichment-engine.md)
- [Risk Scoring](../scoring/risk-scoring.md)
- [Security Considerations](../security/considerations.md)
- [SECURITY.md](../../../SECURITY.md) — AI layer controls
