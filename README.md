# cti

Threat intel ingestion and cross-source (endpoint + cloud) analysis CLI. Defensive
security tooling: ingest indicators of compromise (IOCs), analyze endpoint (EDR/Sysmon)
telemetry and cloud audit logs for IOC matches and anomalies, and correlate findings
across both sources.

## Setup

Requires Python >=3.10.

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env   # then fill in real values -- .env is gitignored, never commit it
```

Optional extras for live/networked ingestion sources (not required for the core,
file-based ingestion paths):

```bash
.venv/bin/pip install -e ".[misp]"   # pymisp, for live MISP API pulls
.venv/bin/pip install -e ".[taxii]"  # taxii2-client, for live TAXII server pulls
```

Run the test suite:

```bash
.venv/bin/pytest -q              # default: all tests except opt-in live-backend tests
.venv/bin/pytest -m live_llm -q  # opt-in only, requires real backend credentials configured
```

## Architecture

`src/cti/` (package `cti`, Typer CLI, `hatchling` build):

```
cli/            Typer commands -- one module per command group, registered in main.py
db/             SQLite schema.sql, connection.py, and repository.py (the ONLY module
                 that builds SQL strings; every query elsewhere goes through it,
                 parameterized with `?` placeholders)
models/         pydantic models mirroring the DB tables (indicator, endpoint, cloud,
                 correlation)
ingestion/      TI indicator parsers: json_csv.py, stix.py, misp.py, web.py (stdlib
                 HTML-to-text extraction for ingest-ti-url)
llm/            LLMBackend Protocol + three interchangeable implementations
                 (claude_backend.py, litellm_backend.py, ollama_backend.py) + factory.py,
                 plus schemas.py (structured LLM output shapes)
subagents/      endpoint_agent.py and cloud_agent.py -- the hybrid deterministic+LLM
                 analysis pipelines, plus their prompt templates in prompts/;
                 report_agent.py -- the ingest-ti-url pipeline, plus attack_taxonomy.py
                 (loader for the vendored ATT&CK technique list)
correlation/    engine.py (cross-source join logic) + scoring.py (heuristic scoring)
reporting/      markdown.py -- writes ingest-ti-url's Markdown report to analysis/
data/           attack_techniques.json -- vendored, manually curated seed list of
                 common MITRE ATT&CK Enterprise techniques (see Limitations)
utils/          ioc.py (type inference/normalization), redact.py (log redaction),
                 logging.py, net.py (SSRF-guarded URL fetch for ingest-ti-url)
config.py       pydantic-settings Settings, loaded from env vars / .env
```

**Pipeline flow:**

```
ingest-ti (json/csv/stix/misp)
    -> indicators table (deduped on ioc_type+normalized_value)

analyze-endpoint (Sysmon-like JSON)      analyze-cloud (CloudTrail-like JSON)
    -> endpoint_events                       -> cloud_events
    -> deterministic IOC join (no LLM)        -> deterministic IOC join (no LLM)
    -> heuristic filter -> LLM review         -> heuristic filter -> LLM review
    -> endpoint_findings                      -> cloud_findings

correlate
    -> pivots on shared matched_indicator_id across endpoint_findings/cloud_findings
    -> correlations table, ranked by heuristic score

ingest-ti-url (public report URL)
    -> SSRF-guarded fetch -> HTML-to-text -> single LLM extraction call
    -> indicators table (extracted IOCs, source_type="ti_url")
    -> ATT&CK mapping (LLM selects only from a vendored curated taxonomy;
       any technique_id not in that taxonomy is dropped, not trusted)
    -> Markdown report written to analysis/ (source, summary, IOCs,
       ATT&CK mappings, simulation/detection plan)
```

Every subagent's deterministic IOC-matching pass works with **zero LLM configured** --
the LLM's role is specifically the contextual anomaly narrative/severity judgment
layered on top of that.

## Commands

```
cti --version
cti init-db [--db PATH]

cti ingest-ti <FILE> --format json|csv|stix|misp [--db PATH]
cti ingest-ti-url <URL> [--backend claude|litellm|ollama] [--db PATH] [--out-dir PATH]

cti analyze-endpoint <FILE> [--backend claude|litellm|ollama] [--db PATH]
cti analyze-cloud <FILE> --provider aws|azure|gcp [--backend claude|litellm|ollama] [--db PATH]

cti correlate [--window-minutes 60] [--min-score 0.0] [--output table|json] [--db PATH]

cti verify-backends [--backends claude,litellm,ollama]
```

All commands default `--db` to `./cti.db` (a local SQLite file, gitignored).

## SQLite storage

A single SQLite file (default `./cti.db`) is the store between every pipeline stage:
`sources`, `indicators`, `endpoint_events`/`endpoint_findings`,
`cloud_events`/`cloud_findings`, `correlations`. Schema DDL lives in
`src/cti/db/schema.sql`; `cti init-db` (or any command that needs it) creates the file
and tables if they don't already exist. All access goes through
`src/cti/db/repository.py`, which uses parameterized queries exclusively -- ingested
TI/telemetry is untrusted external input, so no query is ever string-built from it.

## Offline synthetic demo (local reporting exercise)

`ingest-ti` / `analyze-endpoint` / `analyze-cloud` / `correlate` can be run fully
offline against the fixtures in `tests/data/` -- no network, no `.env`, no LLM backend
required:

```bash
cti init-db --db /tmp/demo.db
cti ingest-ti tests/data/shared_ioc_sample.json --format json --db /tmp/demo.db
cti analyze-endpoint tests/data/sysmon_sample.json --db /tmp/demo.db
cti analyze-cloud tests/data/cloudtrail_sample.json --provider aws --db /tmp/demo.db
cti correlate --db /tmp/demo.db --output table
```

`tests/data/shared_ioc_sample.json` carries one synthetic IOC (`198.51.100.44`) shared
with `sysmon_sample.json` (HOST-02) and `cloudtrail_sample.json` (`GetObject`), so this
sequence produces a real cross-source correlated finding rather than an empty result --
the other fixtures' shared IPs (`203.0.113.5`/`203.0.113.77`) aren't pre-loaded as
indicators, so they won't correlate on their own. `analyze-endpoint`/`analyze-cloud`
fall back to deterministic-only IOC matching automatically when no LLM backend is
configured (see "Backend selection" below).

There's no CLI command that writes a Markdown report from this pipeline (that's
specific to `ingest-ti-url`) -- a findings summary for this data would be
analyst-authored from the SQLite output. Both the db and any such summary belong under
`analysis/` (gitignored, regenerable), not checked into the repo.

## Public report ingestion (`ingest-ti-url`)

`cti ingest-ti-url <URL>` fetches a public report, extracts IOCs and maps ATT&CK
techniques with an LLM, proposes a simulation/detection plan, and writes a Markdown
report to `analysis/` (gitignored, created on first run). It is the only command in
this codebase that fetches an arbitrary, user-supplied URL over the network, so it
carries its own safety controls, all in `src/cti/utils/net.py`:

- Scheme allowlist (`http`/`https` only); hostname resolution is checked against
  private/loopback/link-local (including the `169.254.169.254` cloud metadata
  address)/multicast/reserved ranges before any request is made.
- Every redirect hop is re-validated against those same checks before being
  followed (not just the original URL) -- a public-looking URL that 302s to an
  internal address is rejected, not silently followed.
- A response-size cap and timeout bound resource use from a malicious or
  misbehaving report host.
- Documented residual risk: a DNS-rebinding TOCTOU gap between the resolve-check
  and the actual connection. Accepted for this tool's threat model (an analyst
  fetching a URL they chose), not closed via IP-pinned connections -- see
  Limitations.

ATT&CK technique mapping is constrained to a small vendored, manually curated seed
list (`src/cti/data/attack_techniques.json`), not free LLM generation from memory:
the prompt instructs the model to select only from that list, and
`subagents/report_agent.py` separately drops any `technique_id` the model returns
that isn't actually in the taxonomy, as defense in depth against hallucinated
technique IDs.

Unlike `analyze-endpoint`/`analyze-cloud`, this command has no deterministic-only
fallback -- if no LLM backend is reachable, only the source URL is recorded and a
stub report notes that TTP/IOC/ATT&CK extraction was skipped.

## Integrations: what's ours vs. external

- **Code we wrote**: `src/cti/llm/claude_backend.py`, `litellm_backend.py`,
  `ollama_backend.py` are thin adapters implementing a common `LLMBackend` interface
  (`llm/base.py`). They format prompts, call out, and validate/retry-once on structured
  JSON output.
- **External services we don't host**: Anthropic's Claude API (`api.anthropic.com`,
  via the `anthropic` SDK); a LiteLLM proxy (any URL you configure, run by you or your
  org); a local or remote Ollama server (default `http://localhost:11434`, run by you).
  `cti` never bundles, starts, or manages any of these -- it only makes outbound calls
  to whichever one you explicitly select for a given command.

## Backend selection is opt-in only -- never automatic

There is **no environment variable or config field that changes the default LLM
backend**. `analyze-endpoint`, `analyze-cloud`, and `verify-backends` all default their
`--backend`/`--backends` option to the literal `"claude"`. LiteLLM or Ollama are only
ever used when explicitly passed on that specific command invocation
(`--backend litellm`, `--backend ollama`, or `--backends claude,litellm,ollama`) --
never selected automatically, silently, or as a fallback if Claude is unavailable (a
missing/failed primary backend falls back to deterministic-only analysis with no LLM
at all, never to a different LLM). This is enforced at the `llm/factory.get_backend()`
level, not just in the CLI, so it can't be reintroduced by accident.

`cti verify-backends` is the one command designed to actually contact whichever
backend(s) you explicitly list, to confirm reachability and structured-output
conformance -- run it deliberately, with the relevant credentials/URLs configured.

## Development history / checkpoints

This project was built milestone-by-milestone, each ending in a working, tested,
committed state ("context checkpoints"). See `git log --oneline` for the full sequence
-- scaffolding, SQLite storage layer, each ingestion format, the LLM backend
abstraction, each subagent, the correlation engine, end-to-end integration test, each
additional backend, and `verify-backends`, in that order. Each commit is independently
revertable and was verified (tests + manual smoke test) before being made.

## Limitations

- STIX ingestion only extracts **simple single-comparison patterns**
  (e.g. `[ipv4-addr:value = '...']`); compound patterns (AND/OR, multiple comparisons)
  are logged and skipped, not partially/incorrectly parsed.
- MISP and TAXII ingestion cover **static file exports** only; live API pulls
  (`pymisp`, `taxii2-client`) are optional extras, not wired into any CLI command yet.
- Cloud log parsing uses one CloudTrail-shaped event model for all three providers
  (`--provider aws|azure|gcp` just tags the source); Azure Activity Log / GCP Audit Log
  field-mapping differences are not yet handled provider-specifically.
- Correlation scoring is a documented heuristic formula (`correlation/scoring.py`), not
  a trained/ML model -- weights can be tuned but are hand-set.
- Each finding stores one "primary" triggering event; related events (if any) would need
  to live in `details_json`, which isn't currently populated by the subagents.
- No runtime resume/checkpoint feature for long analysis runs -- "checkpoints" in this
  project refer to the git commit history during development, not an app feature.
- `ingest-ti-url`'s ATT&CK mapping uses a small, manually curated seed taxonomy
  (~44 common Enterprise techniques in `src/cti/data/attack_techniques.json`), not
  a live or version-pinned MITRE ATT&CK export -- treat mappings as a starting
  point and verify technique IDs before acting on them (the generated report
  repeats this disclaimer).
- `ingest-ti-url`'s SSRF guard has a documented, accepted residual DNS-rebinding
  TOCTOU gap (the hostname is resolved and checked, then the HTTP client
  resolves again on connect) -- see "Public report ingestion" above.
