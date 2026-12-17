# VeilSeed — Persistent Engineering Context Log

## Current Status
- **Phase:** Phase 5 Complete (`v1.0.0` Open-Source Release Ready) → Moving to Phase 6 (Handoff)
- **Repository:** `https://github.com/Jay-D21/veilseed`
- **Target Stack:** Rust (`stable-x86_64-pc-windows-gnu`, edition 2021) with bundled SQLite (`rusqlite 0.32` / SQLite `3.46.0`)

## Completed Architecture & Modules
1. **`src/cli.rs` & `src/main.rs`:**
   - Commands: `scan` (`--config`, `--format table|json|markdown|sarif`, `--fail-on-pii`, `--include-values`), `init`, `run` (aliases: `scrub`, `subset`, `--seed`, `--mask table.column=strategy`, `--in-place --yes-i-am-sure`), `verify` (`--strict`, `--format table|json|markdown|html`), `diff` (`--samples`, `--json`), `graph` (`--format table|mermaid|dot|json`), `mcp`, `demo`, `doctor`.
2. **`src/pii/` (Dual-Signal PII & Secret Discovery):**
   - `heuristics.rs`: Camel/snake/kebab token classifier avoiding `_id` FK false positives.
   - `validators.rs`: RFC-5322 email, E.164/formatted phone (with ISO date & UUID exclusion), Luhn credit card checksum, ISO-7064 MOD-97 IBAN, SSN area/group/serial validation, real base64url-decoded JWT header verification (`alg`/`typ`), secret prefix & embedded URI credential & Shannon entropy detector, ISO/RFC3339 DOB matcher, `[REDACTED]` exclusion.
   - `json_scan.rs`: Recursive JSONPath walker (`$.a.b[*].email`) scanning nested strings and geo-numeric fields.
   - `mod.rs`: Supports `[[custom_rules]]` user-defined regex patterns with configurable severity, strategy, and domain tag.
3. **`src/masking/` (Cryptographic Deterministic Pseudonymization):**
   - HMAC-SHA256 with domain separation (`domain\0input`) for cross-table and cross-format join consistency.
   - `MaskMemo`: FNV-1a 64-bit policy signature cache avoiding per-cell `String` key allocations on hot paths, plus `UNIQUE` constraint collision guard.
   - Supports `fake_name`, `fake_first_name`, `fake_last_name`, `fake_email`, `fake_phone`, `fake_address`, `fake_city`, `fake_zip`, `fake_ssn`, `fake_cc`, `fake_iban`, `fake_ip` (RFC 6598/5737 safe pools), `date_shift`, `numeric_noise`, `mask_partial`, `hash_token`, `redact`, `nullify`, `keep`, `json_paths`, and custom regex auto-scrubbing.
4. **`src/graph/mod.rs`:**
   - Directed FK schema graph, Kahn's topological ordering with deterministic cycle handling, Mermaid ER export, Graphviz `.dot` export, and seeded SplitMix64 `deterministic_sample_indices`.
5. **`src/engines/` (Polyglot Native Engines):**
   - `sqlite.rs`: Bundled SQLite introspector, two-phase FK frontier closure (`compute_subset_rowids`), zero-allocation fast-path for unconfigured non-JSON columns, batched transactions, `SQLite -> SQLite` and `SQLite -> SQL dump`.
   - `sqldump.rs`: Streaming item splitter supporting MySQL/SQLite `CREATE TABLE` + `INSERT`, AND PostgreSQL `COPY ... FROM stdin` (`\.` terminated, `\N` NULLs, escape decoding, leading-zero & non-finite float safety, `public.` schema stripping, `ALTER TABLE ONLY ... ADD CONSTRAINT FOREIGN KEY`), real FK violation checker, `SQL dump -> SQL dump` and `SQL dump -> SQLite`.
   - `tabular.rs`: Streaming CSV/TSV & JSONL engines, shared cell masking helper, mixed-directory cross-file FK closure (`[relations]`), cross-file FK violation checking, and preview sampler for MCP.
6. **`src/verify/` & `src/mcp/`:**
   - Aho-Corasick multi-pattern canary leak scanner (SQLite, SQL dump, CSV/TSV, JSONL, Directory + nested JSON scalars), NULL ratio drift metrics, `NumericFidelity` mean drift % computation, `--strict` enforcement, interactive SVG FK graph HTML audit dashboard, SARIF 2.1.0 & Markdown reports.
   - Privacy-preserving JSON-RPC 2.0 `stdio` MCP server (`veilseed_scan`, `veilseed_preview`, `veilseed_run`, `veilseed_verify`) supporting all file formats.

## Phase 4 Upgrade Iterations Completed
1. **Iteration 1 (Commit `62d155d`):** Two-phase FK frontier closure eliminating fanout explosion, Aho-Corasick multi-pattern canary verification, `MaskMemo` + `UNIQUE` collision guard, RFC 6598/5737 safe IPv4 synthesis.
2. **Iteration 2 (Phase 4 Completion):** Zero-alloc FNV-1a `MaskMemo` + SQLite non-JSON fast-path, PostgreSQL `COPY ... FROM stdin` dump parser & `public.` schema support, `[[custom_rules]]` regex engine, CLI `--mask` / `--seed` / `graph` (`dot`/`mermaid`/`json`) / `verify --strict`, `NumericFidelity` mean drift auditing, end-to-end CLI binary tests (`tests/cli_tests.rs`), adversarial cycle/Unicode/corrupt-JSON tests, and 100k-row release benchmark (`455 ms` internal / `~220k rows/s`).

## Phase 5 Release Artifacts Completed
1. Flagship `README.md` with badges, problem statement, Mermaid architecture diagram, quickstart, CLI/TOML/MCP docs, and verified 100k-row benchmarks.
2. `launch_kit/ANNOUNCEMENTS.md` for Show HN, Reddit, Product Hunt, and X/LinkedIn.
3. GitHub CI workflow (`.github/workflows/ci.yml`), MIT `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.github/ISSUE_TEMPLATE/`.
4. Packaged release artifacts (`veilseed-v1.0.0-x86_64-pc-windows-gnu.zip` and `veilseed-1.0.0.crate`) attached to tagged GitHub Release `v1.0.0`.
