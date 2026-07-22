# Handoff notes

Status as of this writing: milestones M0-M12 complete and committed, plus a follow-up
milestone adding `ingest-ti-url` (public report ingestion -> IOC/TTP extraction ->
ATT&CK mapping -> simulation plan -> Markdown report). See `git log --oneline` for
the exact milestone sequence and commit messages.

## What's implemented

- `ingest-ti` for JSON, CSV, STIX 2.1 (local bundle file), and MISP (static JSON export)
- `ingest-ti-url <URL>`: fetches a public report (SSRF-guarded), extracts IOCs,
  maps MITRE ATT&CK techniques against a vendored curated taxonomy, proposes a
  simulation/detection plan, and writes a Markdown report to `analysis/`. LLM-only
  (no deterministic fallback) -- see "Key design decisions" below.
- `analyze-endpoint` / `analyze-cloud`: hybrid deterministic-IOC-match + LLM-assisted
  anomaly detection, working with zero LLM configured (deterministic pass only)
- `correlate`: cross-source correlation pivoting on shared indicator matches, heuristic
  0-1 scoring, in-window/out-of-window/one-sided cases all handled
- Offline synthetic demo workflow (`ingest-ti` + `analyze-endpoint` +
  `analyze-cloud` + `correlate` against `tests/data/` fixtures, including
  `shared_ioc_sample.json` added specifically to produce a real cross-source
  correlation) exercised end-to-end with no network/LLM backend. See README's
  "Offline synthetic demo" section.
- Three interchangeable LLM backends (Claude, LiteLLM, Ollama) behind one
  `LLMBackend` interface, each with schema-validated output and one retry on
  malformed JSON
- `verify-backends`: structural/reachability check for whichever backend(s) are
  explicitly requested
- SQLite storage (7 tables, parameterized access only) as the pipeline's shared state
- 69 tests (68 run by default, 1 opt-in live test), all synthetic fixture data

## Explicitly deferred / not implemented

- Live TAXII server pulls and live MISP API pulls (`taxii2-client`/`pymisp` are
  declared as optional extras in `pyproject.toml` but nothing calls them yet -- only
  static local file ingestion is wired up)
- Provider-specific field mapping for Azure Activity Log / GCP Audit Log (currently
  all three providers share one CloudTrail-shaped event model)
- `details_json` on findings is defined in the schema but not populated by either
  subagent -- there's no "related events" linkage beyond the one primary event per
  finding
- Any ML-based correlation scoring (current scoring is a fixed, documented heuristic
  formula in `correlation/scoring.py`)
- Any runtime state-resume/checkpoint feature -- "checkpoints" here mean the
  milestone-based git commit history from development, not an app-level feature

## Key design decisions worth knowing before extending this

- **Backend selection is explicit-only, enforced at `llm/factory.get_backend()`**:
  there is no config/env var that changes which LLM backend gets used by default.
  Every command defaults to `"claude"` literally. If you add a new LLM-calling
  command, follow the same pattern -- do not read a "default backend" from
  `Settings`, because that field was deliberately removed (see the M12 commit and
  the README's "Backend selection is opt-in only" section) after review.
- **Subagents are hybrid, not LLM-only by design**: `endpoint_agent.py`/
  `cloud_agent.py` always run a deterministic SQL join against known indicators
  first (works with `backend=None`), and only spend an LLM call on events that pass
  a cheap heuristic filter. Don't refactor this into an LLM-only pipeline without
  discussing it -- the "works with zero LLM configured" property is intentional.
- **All test/fixture data is synthetic on purpose**: RFC 5737 test-net IP ranges
  (`192.0.2.x`/`198.51.100.x`/`203.0.113.x`), `.example` domains, well-known test
  hashes (e.g. EICAR's MD5). Never replace these with real IOCs or real
  telemetry/log excerpts, even for a "quick check" -- keep that discipline going
  forward.
- **`db/repository.py` is the only place SQL gets built.** A couple of functions
  interpolate column *names* (fixed literal tuples defined in the file, never
  derived from input) into f-strings for the `INSERT` column list, but every
  *value* uses `?` placeholders. Keep new queries consistent with that pattern.
- **`ingest-ti-url` is the first command that fetches a user-supplied URL.**
  Every outbound fetch MUST go through `utils/net.py`'s `fetch_url_safely()` --
  it's the only SSRF-guarded path (scheme allowlist, per-redirect-hop
  IP-range re-validation, size cap, timeout). Don't add a second, unguarded
  `httpx.get(...)` call anywhere else for user-supplied URLs.
- **ATT&CK technique IDs are never trusted from the LLM alone.** The prompt
  constrains the model to `subagents/attack_taxonomy.py`'s vendored list, and
  `report_agent.py` separately filters out any `technique_id` not actually in
  that taxonomy after parsing. If you extend the taxonomy or the prompt, keep
  both the prompt-level instruction and the code-level filter in sync -- the
  filter is the one that actually matters if the prompt constraint is ever
  bypassed by model behavior.

## Known caveats

- `litellm` pins several of its own dependencies exactly (including
  `pydantic-core==2.41.5`), which forced a `pydantic` downgrade from `2.13.4` to
  `2.12.5` at install time (and `python-dotenv` from `1.2.2` to `1.0.1`). This was
  verified safe (full test suite green) when it happened, but if you bump `litellm`
  later, re-run the full suite and re-check `pip list` for unexpected pins.
- `cti verify-backends --backends ollama` (or any explicit request that includes
  `ollama`) makes a **real** local HTTP connection attempt to `OLLAMA_BASE_URL`
  (default `http://localhost:11434`) -- if nothing is listening there, it correctly
  reports `fail`, not `skip` (Ollama has no "missing config" state since it always
  has usable defaults). This is intentional, not a bug, but worth knowing before
  running the command in an environment without Ollama installed.
- No `sqlite3` CLI is installed in this dev environment; inspection during
  development used Python's stdlib `sqlite3` module directly instead.
- `utils/net.py`'s SSRF guard has an accepted, documented residual
  DNS-rebinding TOCTOU gap (resolve-and-check happens, then the HTTP client
  re-resolves on connect a moment later). Reasonable for this tool's threat
  model (an analyst running it against a URL they chose) but not fully closed;
  revisit with IP-pinned connections if this is ever exposed to less-trusted
  input than an interactive CLI user.
- `src/cti/data/attack_techniques.json`'s ~44-technique list was manually
  curated from existing knowledge, not fetched live from MITRE (no web access
  was used to build it) -- review/expand it against the current live MITRE
  ATT&CK Enterprise matrix before treating it as complete or authoritative.

## Resuming development

```bash
python3 -m venv .venv        # if starting fresh
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest -q          # should show tests passing, 1 deselected (live test)
```

Read `README.md` for the command reference and architecture overview. The commit
history is milestone-ordered and each commit message describes exactly what that
milestone added -- reading `git log -p <commit>` for any milestone is a reliable way
to understand how a given piece was built and tested.
