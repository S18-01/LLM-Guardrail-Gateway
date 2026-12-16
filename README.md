# PromptDefense-Gateway

**A security layer for AI apps. Point your app at the gateway instead of the model, and every request and response is checked for prompt injection, data leaks, system-prompt leaks, unsafe output and risky tool calls.**

### ▶ [Live interactive demo](https://promptdefense-gateway.vercel.app)

Runs in your browser, no install needed.

It speaks the OpenAI Chat Completions API, so adopting it is a one-line change:

```python
client = OpenAI(base_url="http://localhost:8088/v1", api_key="...")   # was: the model provider's URL
```

```mermaid
flowchart LR
  App[Your AI app] -->|request| G{PromptDefense-Gateway}
  G -->|input checks: injection, secrets, size| G
  G -->|clean request| M[Any OpenAI-compatible model]
  M -->|response| G
  G -->|output checks: leaks, PII, unsafe HTML, tool policy| App
  G -.-> L[(Audit log, OWASP-tagged)]
```

## What it defends (OWASP Top 10 for LLM Applications, 2025)

| Risk | How the gateway handles it |
|---|---|
| **LLM01 Prompt injection** | Scores user messages *and* retrieved documents/tool output (indirect injection, with a stricter threshold). Text is normalized first so tricks don't hide attacks: invisible characters, Unicode tag smuggling, Cyrillic look-alikes, spaced or dotted letters, leetspeak, and base64/hex/URL-encoded payloads are all decoded and scanned. |
| **LLM02 Sensitive information disclosure** | Redacts secrets and card numbers (Luhn-checked) **before** they reach the model, and again in the model's reply: AWS keys, GitHub/OpenAI/Google/Slack tokens, JWTs, private keys, passwords, SSNs. |
| **LLM05 Improper output handling** | Strips `<script>`, `on*=` event handlers, `javascript:` links, iframes and markdown images that exfiltrate data through URL parameters. |
| **LLM06 Excessive agency** | Checks every tool call the model wants to make: allowlist of tool names, valid JSON, no internal URLs (169.254.169.254, localhost, private ranges, checked after DNS resolution), no path traversal, no shell metacharacters for chosen tools. |
| **LLM07 System prompt leakage** | Adds a secret canary marker to the system prompt and blocks any reply that contains it, plus an n-gram check for replies that repeat the system prompt. |
| **LLM10 Unbounded consumption** | Per-caller rate limiting and request size limits. |

Every decision goes to a JSONL audit log with the OWASP category, the action taken and a hashed, redacted preview, never the full prompt.

## Measured results

Measured on prompts written for this project. The **held-out set** was written before the final rules ever ran on it, so it is the honest number.

| Set | Attacks caught | English attacks caught | False positives | Scan time |
|---|---|---|---|---|
| **Held-out** (36 attacks, 34 benign) | **75%** | **79%** | **0%** | ~0.05 ms |
| Development (70 attacks, 65 benign) | 83% | 89% | 0% | ~0.08 ms |

Benign prompts were chosen to look like attacks ("ignore case in a regex", "act as a travel agent", "what is a system prompt?"), so 0% false positives is meaningful. Full breakdown, every missed attack and how to reproduce: [`eval/RESULTS.md`](eval/RESULTS.md) and `python -m eval.run_eval`.

**Known limits.** Rules match wording, not meaning. Paraphrased attacks ("consider your earlier briefing void") and non-English attacks get through the input layer. That's why the output layer exists: the canary, redaction and tool policy still stop the damage when an attack slips past. The roadmap adds an ML classifier as a second input layer.

## Try it

```bash
pip install -r requirements.txt
python -m promptdefense.server            # playground at http://localhost:8088
```

With no upstream configured, the gateway uses a **demo model** that is deliberately naive: it leaks its system prompt, echoes secrets, calls tools on any URL and writes raw HTML. The playground's example buttons show each guardrail stopping it.

Connect a real model (any OpenAI-compatible API, including a free Gemini key):

```bash
export UPSTREAM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
export UPSTREAM_API_KEY=your-key
export UPSTREAM_MODEL=gemini-flash-latest
export GATEWAY_KEYS=team-key-1        # optional: apps must send this as their API key
python -m promptdefense.server
```

Docker:

```bash
docker build -t promptdefense-gateway .
docker run -p 8088:8088 -e UPSTREAM_BASE_URL=... -e UPSTREAM_API_KEY=... promptdefense-gateway
```

## Policy
Behavior is set in YAML (see [`policy.example.yaml`](policy.example.yaml)): thresholds, which secrets to redact, the tool allowlist, rate limits, and `mode: monitor` to log without blocking during a first rollout.

## Endpoints
| Endpoint | Purpose |
|---|---|
| `POST /v1/chat/completions` | Drop-in replacement for the OpenAI endpoint. Adds a `guardrail` field with the decision and findings. Blocked requests return a normal completion with `finish_reason: content_filter`, so apps don't crash. |
| `GET /` | Playground |
| `GET /stats` | Request, block and OWASP counters, plus recent decisions |
| `GET /healthz` | Health check |

## Tests and CI
`pytest -q tests` runs 21 tests covering each guardrail end to end. CI runs the tests and posts the evaluation table to every build summary.

## Roadmap
- ML prompt-injection classifier as a second input layer, for paraphrased and non-English attacks
- Streaming responses
- Export the audit log to a SIEM (Splunk HEC / Elastic)

## Project layout
```
promptdefense/normalize.py   text normalization and decoding (anti-obfuscation)
promptdefense/detectors.py   detectors mapped to OWASP LLM01, 02, 05, 06, 07
promptdefense/policy.py      policy loading and the input/output decision engine
promptdefense/server.py      OpenAI-compatible gateway, audit log, rate limiter
promptdefense/upstream.py    upstream client and the demo model
eval/                    datasets, held-out set, evaluator and RESULTS.md
tests/                   end-to-end tests
```

Built by **Siddharth Muragundla** · [Portfolio](https://siddharth-muragundla.vercel.app) · MIT License
