# VeilSeed — Persistent Engineering Context Log

## Current Status
- **Phase:** Phase 3 Complete → Moving to Phase 4 (Comprehensive Testing, Self-Critique Upgrades & Benchmarking)
- **Repository:** `https://github.com/Jay-D21/veilseed`
- **Target Stack:** Rust (`stable-x86_64-pc-windows-gnu`, edition 2021) with bundled SQLite (`rusqlite`)

## Completed Architecture & Modules
1. **`src/cli.rs` & `src/main.rs`:**
   - Commands: `scan`, `init`, `run` (aliases: `scrub`, `subset`, with `--in-place --yes-i-am-sure` safety guard), `verify` (table, JSON, Markdown, self-contained HTML dashboard), `diff` (schema + FK diff + redacted sample comparison), `mcp`, `demo`, `doctor`.
2. **`src/pii/` (Dual-Signal PII & Secret Discovery):**
   - `heuristics.rs`: Camel/snake/kebab token classifier avoiding `_id` FK false positives.
   - `validators.rs`: RFC-5322 email, E.164/formatted phone (with ISO date & UUID exclusion so `birth_date` never collides with phone), Luhn credit card checksum, ISO-7064 MOD-97 IBAN, SSN area/group/serial validation, real base64url-decoded JWT header verification (`alg`/`typ`), secret prefix & embedded URI credential & Shannon entropy detector, ISO/RFC3339 DOB matcher, `[REDACTED]` exclusion.
   - `json_scan.rs`: Recursive JSONPath walker (`$.a.b[*].email`) scanning nested strings and geo-numeric fields.
3. **`src/masking/` (Cryptographic Deterministic Pseudonymization):**
   - HMAC-SHA256 with domain separation (`domain\0input`) for cross-table and cross-format join consistency.
   - Format-preserving `fake_phone`, brand-preserving Luhn `fake_cc`, MOD-97 `fake_iban`, RFC-5737 `fake_ip`, non-900-safe `fake_ssn`, non-zero `date_shift` (RFC3339, SQL datetime, ISO date, US date), `numeric_noise`, `mask_partial`, `hash_token`, `redact`, `nullify`, and `json_paths` recursive mutator.
   - Self-collision guards on name synthesizers.
4. **`src/graph/mod.rs`:**
   - Directed FK schema graph, Kahn's topological ordering with deterministic cycle handling, Mermaid ER export, and shared seeded SplitMix64 `deterministic_sample_indices`.
5. **`src/engines/` (Polyglot Native Engines):**
   - `sqlite.rs`: Bundled SQLite introspector, bidirectional fixed-point FK closure (`compute_subset_rowids`), batched transactions, `SQLite -> SQLite` and `SQLite -> SQL dump`.
   - `sqldump.rs`: Balanced-parenthesis `CREATE TABLE` DDL parser (supports MySQL `ENGINE=...`, SQLite `WITHOUT ROWID`/`STRICT`, inline & `ALTER TABLE` FKs), multi-row `INSERT` parser/emitter, seeded subsetting, real FK violation checker (`count_dump_fk_violations`), `SQL dump -> SQL dump` and `SQL dump -> SQLite`.
   - `tabular.rs`: Streaming CSV/TSV & JSONL engines, shared cell masking helper, mixed-directory cross-file FK closure (`[relations]`), cross-file FK violation checking, and preview sampler for MCP.
6. **`src/verify/` & `src/mcp/`:**
   - Multi-format canary leak scanner (SQLite, SQL dump, CSV/TSV, JSONL, Directory + nested JSON scalars), NULL ratio drift metrics, content-validated residual high-risk check, interactive SVG FK graph HTML audit dashboard, SARIF 2.1.0 & Markdown reports.
   - Privacy-preserving JSON-RPC 2.0 `stdio` MCP server (`veilseed_scan`, `veilseed_preview`, `veilseed_run`, `veilseed_verify`) supporting all file formats.

## Next Steps (Phase 4)
1. Audit & execute **2 mandatory "Make It 10x Better" iterations** (e.g., streaming fast-path / cached prepared masking & parallel table processing, plus expanded dataset support such as PostgreSQL `COPY ... FROM stdin` dumps, `--strict` / JSONPath CLI overrides, custom regex rules in `veilseed.toml`, and `table_comparisons` numeric mean drift / distinct cardinality fidelity!).
2. Expand test suite with fuzz/edge-case tests (corrupted inputs, empty DBs, SQLite cyclic FKs, MySQL/PostgreSQL dump quirks, large 100k-row stress & latency benchmarks, `--in-place` safety, CLI binary assertions).
3. Record all benchmark metrics in `logs/BUILD_AND_TEST_LOG.md`.
