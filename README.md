# Agent Traffic Intelligence

[![CI](https://github.com/jccontrerasg08-cpu/agent-traffic-intelligence/actions/workflows/ci.yml/badge.svg)](https://github.com/jccontrerasg08-cpu/agent-traffic-intelligence/actions/workflows/ci.yml)
[![CodeQL](https://github.com/jccontrerasg08-cpu/agent-traffic-intelligence/actions/workflows/codeql.yml/badge.svg)](https://github.com/jccontrerasg08-cpu/agent-traffic-intelligence/actions/workflows/codeql.yml)
[![Research notebooks](https://github.com/jccontrerasg08-cpu/agent-traffic-intelligence/actions/workflows/research-notebooks.yml/badge.svg)](https://github.com/jccontrerasg08-cpu/agent-traffic-intelligence/actions/workflows/research-notebooks.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Self-hosted, explainable intelligence for automated and AI-originated web traffic.

> **Status: pre-alpha / observe-only.** V1 can verify selected machine identities, but ATI still does not block, challenge, throttle, or mutate production traffic.

## At a glance

| | |
|---|---|
| **What** | Classifies web traffic along four independent axes (automation, AI-relatedness, verified identity, risk), explains every score with evidence, and never acts on traffic. |
| **Why it is hard** | The labels that make evaluation possible also leak the answer. Most of the engineering goes into making the evaluation impossible to flatter. |
| **Stack** | Python 3.11 standard library only (cryptography optional), `mypy --strict`, Hypothesis; a FastAPI origin on Railway behind a Cloudflare Worker in the companion [observation laboratory](https://github.com/jccontrerasg08-cpu/ati-observation-lab); BigQuery for run results. |
| **Evidence** | 506 tests with an 85% coverage gate; 22/22 live perimeter checks in production; a 24-session live campaign through the real edge. |
| **Read next** | [Case study](docs/case-study.md) · [Jupyter ML workbench](notebooks/01_ati_pf2_ml_research.ipynb) · [Engineering principles](docs/engineering-principles.md) · [Documentation map](docs/README.md) |

## Why this exists

Modern web traffic no longer fits a single `human | bot` flag. A verified search crawler, an AI training crawler, a user-triggered AI fetcher, browser automation, and an abusive scraper can all be automated while having very different identities, purposes, and risk.

Agent Traffic Intelligence keeps those dimensions separate:

- `automation_score`: evidence that the request/session is automated.
- `ai_score`: evidence that the automation is AI-related.
- `identity_confidence`: evidence that a claimed actor identity is authentic.
- `risk_score`: evidence that observed behavior is operationally risky or abusive.

A User-Agent claim is **not** identity verification. V1 can add independent network or cryptographic evidence without automatically changing automation, AI-relatedness, or risk.

## Architecture

```text
JSONL access logs
      |
      v
parser + privacy transform
      |\
      | +--> ephemeral VerificationContext
      |        raw source address/signature material
      |        never persisted in RequestEvent
      v
normalized RequestEvent
      |\
      | +--> curated agent registry ----> claimed identity
      |                                  |
      |                                  +--> official ranges / FCrDNS
      |                                  +--> RFC 9421 / Web Bot Auth
      |                                           |
      |                                           v
      |                                  verification evidence
      v
request/session features
      |
      +-----> evidence rules
                 |
                 v
       independent logistic scores
                 |
                 v
         detection JSONL
```

The deterministic core has **zero third-party Python runtime dependencies**. Cryptographic verification is an optional extra.

## Modular architecture and reproducible environments

ATI remains one Python distribution, but its boundaries are now explicit: `ingestion` normalizes authorized JSONL; `detection` composes evidence and scores; `identity` verifies independent claims; `evaluation` measures labeled artifacts, with `evaluation.campaign` for controlled-campaign planning and `evaluation.pf2` for the ATI-PF-2 session protocol, baseline ladder and warehouse export; `runtime` owns the no-UI technical adapter; and `research` contains **contracts only** for proposed directions that are not active detectors. Compatibility facades retain the existing `engine`, `parsers`, `service`, `campaign_protocol` and `pf2_protocol` import paths.

Explore the optional [Jupyter research workbench](notebooks/01_ati_pf2_ml_research.ipynb) for reproducible synthetic adversarial-transfer experiments. Install it with `python -m pip install -e ".[research]"`; this does not add dependencies to the runtime core.

Use the versioned profiles instead of improvising test environments:

```bash
make test-core          # parser, models, features, rules, scoring
make test-identity      # offline fixtures and verification behavior
make test-service       # no-UI HTTP contract
make test-evaluation    # metrics, campaigns, ATI-PF-2 protocol, baseline and export
make test-controlled    # CLI flows plus evaluation and the local lab target
make test-research      # research contracts only, not experimental detection
make smoke-service      # installed-wheel service process on loopback
```

Read [`docs/architecture/README.md`](docs/architecture/README.md), [`docs/cases-and-variations.md`](docs/cases-and-variations.md), and [`environments/README.md`](environments/README.md) before adding an environment, data source, or detector variant.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install -e .
ati registry validate
```

If your input contains a raw client IP, set a secret pseudonymization key. The key is never written to output.

```bash
export ATI_HASH_KEY='replace-with-a-long-random-secret'
ati analyze examples/data/access.jsonl --source nginx --output detections.jsonl
```

Explain one result:

```bash
ati explain detections.jsonl --request-id '<request-id>'
```

For PowerShell:

```powershell
$env:ATI_HASH_KEY = 'replace-with-a-long-random-secret'
ati analyze examples/data/access.jsonl --source nginx --output detections.jsonl
```

## See it work: a claim is not an identity

[`examples/data/identity-demo.jsonl`](examples/data/identity-demo.jsonl) holds three
requests: GPTBot from an address OpenAI publishes, the identical User-Agent from an address
it does not, and an ordinary browser.

```bash
python -m pip install -e .
export ATI_HASH_KEY='demo-only' ATI_SOURCE_CACHE="$(mktemp -d)"

ati analyze examples/data/identity-demo.jsonl --verify-identity --output before.jsonl
ati sources refresh --provider openai    # the only step that touches the network
ati analyze examples/data/identity-demo.jsonl --verify-identity --output after.jsonl
```

Output from a run on 2026-10-05, with scores rounded:

| Request | automation | ai | identity | before refresh | after refresh |
|---|---:|---:|---|---|---|
| GPTBot from `132.196.86.10` (published by OpenAI) | 0.86 | 0.83 | 0.06 → **0.94** | `claimed`: range source unavailable | **`verified`**: address in the official range |
| Same GPTBot User-Agent from `203.0.113.42` | 0.86 | 0.83 | 0.06 | `claimed`: range source unavailable | `claimed`: not in a positive-only list, which is not proof of fraud |
| Browser | 0.10 | 0.05 | 0.03 | no claim | no claim |

Three properties are visible:

- The User-Agent makes both GPTBot requests look automated and AI-related. It never makes
  them *identified*.
- Without fresh evidence ATI says `unavailable` and does not guess. Analysis never fetches
  anything on its own.
- Absence from a positive-only list leaves a claim unconfirmed, not failed. Only
  contradicting evidence yields `failed`.

The published ranges change over time, so the first row may need a current address from
[`gptbot.json`](https://openai.com/gptbot.json).

## V1 verified identity

Install the optional cryptographic stack when RFC 9421 / Web Bot Auth verification is needed:

```bash
python -m pip install -e '.[verification]'
```

External identity sources are refreshed **explicitly**. `ati analyze` never downloads or silently refreshes provider material.

```bash
ati sources status
ati sources refresh
ati sources validate
```

By default the cache lives under `~/.cache/agent-traffic-intelligence/identity-sources`. Override it with `ATI_SOURCE_CACHE` when an operator needs an explicit location.

Analyze with verification enabled:

```bash
ati analyze examples/data/access.jsonl \
  --source nginx \
  --verify-identity \
  --verification-mode offline \
  --output verified.jsonl
```

Verification modes:

- `offline`: cached official ranges and cached cryptographic material only; no DNS verification.
- `hybrid`: cached material plus provider-documented FCrDNS where configured.
- `live`: currently has the same verifier availability as `hybrid`; source downloads remain an explicit `ati sources refresh` operation.

Verification can resolve to `claimed`, `verified`, `failed`, or `conflicted`. Operational failures such as missing cache, DNS failure, stale source material, or an unavailable optional dependency do not become identity failures by themselves.

Current provider verification policy is deliberately conservative:

- OpenAI: agent-scoped official range publications where available.
- Google: official crawler range publications, provider-documented FCrDNS, and `Google-Agent` Web Bot Auth material.
- Perplexity: agent-scoped published IP ranges.
- Anthropic: no IP-range verification is configured because Anthropic does not currently publish crawler IP ranges.

See [`docs/identity-verification.md`](docs/identity-verification.md), [`docs/web-bot-auth.md`](docs/web-bot-auth.md), and [`docs/standards-status.md`](docs/standards-status.md).

## Input contract

ATI accepts line-delimited JSON objects. Common Nginx-style keys are recognized:

```json
{
  "time_iso8601": "2026-08-14T08:00:00+00:00",
  "remote_addr": "203.0.113.42",
  "request_method": "GET",
  "request_uri": "/docs?ignored=true",
  "status": 200,
  "body_bytes_sent": 1234,
  "server_protocol": "HTTP/2",
  "http_user_agent": "Mozilla/5.0 compatible; GPTBot/1.0"
}
```

The normalizer strips query strings before generating a `RequestEvent`. Raw IPs are replaced by keyed BLAKE2b pseudonyms. Prefer a pre-pseudonymized `client_id` when your edge can provide one. Generated request identifiers include the input line number, so they are unique within one analyzed JSONL stream even when two records otherwise match.

`ati analyze` and `ati explain` reject lines longer than 1,000,000 characters by default; use `--max-line-characters` to set a stricter or larger operational limit. Session state is bounded by default to 10,000 active clients and 128 events per client. When the active-client limit is reached, ATI evicts the least-recently-used client history; tune `--max-clients`, `--max-events-per-client`, and `--session-window-seconds` for the memory envelope of the deployment. The completion summary reports processed events, active sessions, evictions, and the configured client limit.

When `--output` is used, ATI writes to a sibling temporary file and replaces the destination only after successful processing. This preserves the prior output on errors and makes it safe to intentionally use the same input and output path.

See [`docs/schemas.md`](docs/schemas.md) and [`examples/nginx/ati-json.conf`](examples/nginx/ati-json.conf).

## Browser and local settings

ATI is a **local, origin-side log analyzer**, not a Chrome traffic-capturing extension. Start with the CLI and the settings shown above: `ATI_HASH_KEY` for raw-IP pseudonymization and, only when identity verification is needed, `ATI_SOURCE_CACHE` for an explicit local source-cache location. No browser permission, content script, network interception, request modification, or browser-side log retention is required.

A later browser integration, if explicitly requested, should hand off a user-selected local artifact directory through a native-messaging host with an exact extension-ID allowlist. It must remain observe-only and must not request broad host permissions or capture browser traffic.

## Railway technical service

The versioned [`railway.toml`](railway.toml) starts `ati-service`; it is a small **technical HTTP adapter**, not a page or dashboard. It exposes `GET /health` for Railway and, only after an operator sets `ATI_SERVICE_TOKEN`, `POST /v1/analyze` for authorized `application/x-ndjson` batches. The endpoint computes and returns privacy-safe detections in the response; it does not persist request bodies, detections, labels, source material, or cache state.

The service is strictly observe-only. It never blocks, challenges, throttles, rewrites, forwards, refreshes identity sources, or changes production traffic. The request body must be UTF-8 JSONL and is bounded by `ATI_MAX_REQUEST_BYTES` (10 MB by default), `ATI_MAX_BATCH_EVENTS` (1,000 by default), and `ATI_MAX_LINE_CHARACTERS` (1,000,000 by default). Per-batch session state is bounded with `ATI_MAX_CLIENTS`, `ATI_MAX_EVENTS_PER_CLIENT`, and `ATI_SESSION_WINDOW_SECONDS`.

Set `ATI_HASH_KEY` when submitted records include raw client IPs. Do not use the health endpoint as evidence that the analysis endpoint is authorized: `/health` reports whether it is enabled but never returns the service token or the hash key. The Railway service must receive `PORT` from the platform and defaults to `0.0.0.0`; it requires no volume for its default stateless operation. If identity verification is enabled in a later revision, configure `ATI_SOURCE_CACHE` and persistence deliberately rather than assuming ephemeral disk is suitable.

## Output

V0-compatible analysis omits the `verification` field entirely. With V1 verification enabled, a separate versioned verification payload records the resolved identity state and privacy-safe evidence. This preserves the original four score dimensions while making stronger identity evidence auditable.

Scores remain conservative hand-authored estimates, not calibrated probabilities. Learned calibration is a later milestone.

## Curated identity registry

The packaged registry contains primary-source-backed identities from OpenAI, Anthropic, Perplexity, and Google. Every entry records its official source and `last_verified` date.

Important distinctions encoded in the registry include:

- model-development crawlers vs search crawlers vs user-triggered fetchers;
- company identity vs AI-related purpose, so a service bot from an AI company is not automatically labeled AI traffic;
- current and transitional User-Agent names;
- User-Agent claims vs actual verification.

The registry intentionally does **not** treat `Google-Extended` as an HTTP User-Agent because Google documents it as a robots.txt product token, not a separate crawler User-Agent.

## Behavioral features

ATI keeps feature engineering small and inspectable:

- path depth and static-asset classification;
- bounded per-client request count and duration;
- mean inter-arrival time and coefficient of variation;
- requests per minute;
- asset and error ratios;
- unique-path ratio;
- Shannon path entropy;
- selected non-sensitive browser-context presence flags.

No single behavioral feature is treated as proof of automation.

## Privacy and security defaults

ATI output does not contain:

- raw client IP addresses;
- query-string values;
- Cookie or Authorization values;
- request or response bodies.

Raw source addresses and signature material required for V1 verification live only in an ephemeral `VerificationContext`; they are not copied into normalized events or detections. User-Agent strings remain because they are a core claim signal and should still receive appropriate retention controls.

Read [`SECURITY.md`](SECURITY.md), [`docs/threat-model.md`](docs/threat-model.md), and [`docs/source-trust-policy.md`](docs/source-trust-policy.md) before using real traffic.

## Research positioning

The project is informed by, but does not copy, work including Anubis, CrowdSec, ai.robots.txt, Logwick, cloudflare/web-bot-auth, FingerprintJS BotD, FPScanner, JA4/JA4+, and the leakage literature (Kaufman et al. 2012; Kapoor and Narayanan 2023). The [landscape review](docs/research/open-source-landscape.md) compares them with ATI, with a source for every claim and a table mapping each kind of leakage to the guard that prevents it and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

Our intended differentiation is the combination of:

1. verifiable identity as a first-class dimension;
2. behavior and identity kept separate from risk;
3. explainable evidence for every score change;
4. privacy-minimized server-side operation;
5. unknown-agent discovery and drift-aware ML as later research;
6. vendor-neutral adapters from logs toward reverse proxies, Zeek/Suricata, and edge providers.

## Roadmap

### V0: passive log intelligence

- [x] JSONL parser and privacy transform
- [x] curated agent claims
- [x] request/session features
- [x] explainable rules and four scores
- [x] CLI
- [ ] real-world shadow-mode benchmark dataset
- [ ] probability calibration

### Local evaluation

Evaluate authorized labels against existing automation scores without uploading or retaining a corpus:

```bash
ati evaluate detections.jsonl --labels labels.jsonl --threshold 0.5
```

The evaluator reports coverage, confusion-matrix metrics, and Brier score. It does not train or calibrate a model. See [`docs/evaluation.md`](docs/evaluation.md) for the JSONL contract, label provenance requirements, and leakage-safe benchmark design.

### ATI-PF-2 controlled-session baseline

For an authorized controlled-lab corpus, `ati pf2-preflight` builds a privacy-first
session table behind the ATI-PF-2 feature firewall, `ati pf2-baseline` runs the
constant-prevalence and regularized-logistic ladder over forward-chained temporal,
leave-one-task-out and grouped holdouts, and `ati pf2-export-bigquery` prepares
aggregate warehouse tables without uploading anything. With `--groups-by-session`, holdouts
are grouped by participant, so a model is never scored on a person it was trained on.

`ati pf2-simulate` plans a collection before anyone is recruited: on synthetic matched
corpora with person-to-person variation, it reports how often the ladder detects a given
difference at each corpus size. Its first result is a recruitment target of 12 participants
with 3 sessions each ([model improvement evidence](docs/architecture/pf2-model-improvement-evidence.md)).

```bash
ati pf2-simulate --human-model lognormal --sessions-per-cell 1 2 4 --participants 12 \
  --output plan.json
```

With `--automation-model imitate --imitation-fidelity F`, simulated automation replaces a
share *F* of its timer pauses with person-like ones, to test how much imitation it takes
to defeat timing-shape detection
([spec 001](specs/001-adversarial-timing/spec.md)).

With `--scenario reading`, sessions follow the laboratory's reading scenario
`ati-pf2-1.1`: assets load right after their page, and a person's dwell on a page scales
with its reading load from the closed catalogue. Against it, `--automation-model imitate`
draws person-like pauses but places them without regard to the page, and
`--automation-model imitate-content` places them by the page's load. The `content_tempo`
family detects the first and, by design, not the second
([spec 002](specs/002-content-conditional-timing/spec.md)).

`ati pf2-transfer` trains on one adversary and scores another, with new people: the
logistic rung, trained against a timer, ranks a bot that overdoes reading as more human
than people, while a human-reference score that models only people does not (Evidence 7).

`ati external-check --archive dataset.zip --output report.json` runs the same timing
features on Iliou et al.'s public web bot dataset, whose labels come from how each session
was produced. Download the archive yourself from m4d.iti.gr: its licence, CC BY-NC-SA
4.0, forbids committing it here. The report holds aggregates only, and Evidence 5 in the
[model improvement evidence](docs/architecture/pf2-model-improvement-evidence.md) records
what it shows.

```bash
ati pf2-baseline model.jsonl --split-manifest splits.jsonl --output baseline.json \
  --target-false-positive-rate 0.05
```

Thresholds and standardization come from each split's training partition only, and
uncertainty is reported by session-cluster resampling. A `ready-for-baseline` preflight
or an `evaluated` baseline means the declared collection and holdout gates passed — not
that the result generalizes, is calibrated, or defines an operating threshold. See
[`docs/evaluation.md`](docs/evaluation.md) and the live-run record in
[`docs/architecture/pf2-live-collection-evidence.md`](docs/architecture/pf2-live-collection-evidence.md).

### V1: verified identity

- [x] ephemeral verification context preserving V0 privacy/output behavior
- [x] official IP-range verification with provenance/freshness
- [x] provider-documented FCrDNS support
- [x] RFC 9421 / Web Bot Auth optional verification stack
- [x] deterministic resolver with explicit conflicts
- [x] content-addressed source cache and hardened explicit refresh
- [x] `ati sources status|refresh|validate`
- [x] Python 3.11/3.12/3.13 core + verification CI
- [x] wheel/sdist build and clean-install verification
- [ ] additional log/edge adapters beyond the current JSONL/Nginx-oriented seam
- [ ] real-world shadow-mode conformance corpus

### V2: learned detection

- CatBoost/LightGBM/XGBoost benchmarks on leakage-safe splits;
- calibration and cost-sensitive thresholds;
- unseen-family evaluation;
- anomaly discovery and clustering;
- concept-drift experiments with River.

### V3: real-time sensor

A Go or Rust sidecar/reverse proxy in observe-only mode first. Enforcement remains a separate policy component and only follows validated false-positive targets.

## Development

```bash
python -m pip install -e '.[dev,verification]'
pytest --cov=agent_traffic_intelligence
ruff check .
mypy src
```

Or:

```bash
make check
```

Run `make profile-matrix` to exercise every isolated variation plus the installed-wheel smoke contract. Its individual targets are `make test-core`, `make test-identity`, `make test-service`, `make test-research`, `make test-controlled`, `make test-evaluation`, `make package`, and `make smoke-service`. Each profile uses fixtures or loopback only; none refreshes external sources, captures browser traffic, or needs production secrets.

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request.

### Spec-driven development

New features follow [Spec Kit](https://github.com/github/spec-kit). The project's
[constitution](.specify/memory/constitution.md) gathers the principles behind the ADRs into
seven gates that every plan is checked against. Each feature then gets a specification
(what and why), a plan (how, with a Constitution Check), and a dependency-ordered task
list under [`specs/`](specs/). The first, [001 adversarial timing](specs/001-adversarial-timing/spec.md),
tests timing-shape detection against automation that imitates people; the second,
[002 content-conditional timing](specs/002-content-conditional-timing/spec.md), adds a
reading scenario and a feature that asks whether long pauses fall on long pages; the third,
[003 laboratory adversary](specs/003-laboratory-adversary/spec.md), lets the laboratory's
automated cohort run those adversaries for real; the fourth,
[004 transfer evaluation](specs/004-transfer-evaluation/spec.md), scores the model on
automation it was not trained on. In Claude Code the
steps are the `/speckit-specify`, `/speckit-plan`, `/speckit-tasks`, `/speckit-implement`
and `/speckit-converge` skills in `.claude/skills/`.

## Non-goals

- claiming an exact underlying foundation model from traffic without explicit evidence;
- bypassing access controls or anti-bot systems;
- collecting request bodies or credentials;
- shipping a production blocking policy before shadow-mode validation.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
