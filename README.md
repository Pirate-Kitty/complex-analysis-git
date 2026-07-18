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
ingestion/      TI indicator parsers: json_csv.py, stix.py, misp.py
llm/            LLMBackend Protocol + three interchangeable implementations
                 (claude_backend.py, litellm_backend.py, ollama_backend.py) + factory.py
subagents/      endpoint_agent.py and cloud_agent.py -- the hybrid deterministic+LLM
                 analysis pipelines, plus their prompt templates in prompts/
correlation/    engine.py (cross-source join logic) + scoring.py (heuristic scoring)
utils/          ioc.py (type inference/normalization), redact.py (log redaction),
                 logging.py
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
```

Every subagent's deterministic IOC-matching pass works with **zero LLM configured** --
the LLM's role is specifically the contextual anomaly narrative/severity judgment
layered on top of that.

## Commands

```
cti --version
cti init-db [--db PATH]

cti ingest-ti <FILE> --format json|csv|stix|misp [--db PATH]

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
