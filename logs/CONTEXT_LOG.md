# VeilSeed — Persistent Engineering Context Log

## Current Status
- **Phase:** Phase 3 Complete → Entering Phase 4 (Testing, Benchmarking & 2x Upgrade Iterations)
- **Repository:** `https://github.com/Jay-D21/veilseed`
- **Build Health:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --all-targets` (7/7 integration tests) are 100% green.

## Completed Modules
- `src/cli.rs` & `src/main.rs`: Clap v4 CLI with `scan`, `init`, `run`, `verify`, `diff`, `mcp`, `demo`, `doctor`.
- `src/config.rs`: `VeilPolicy` TOML parser/serializer + validation.
- `src/pii/`: Dual-signal PII & secret scanner (heuristics + Luhn CC, IBAN MOD-97, SSN, JWT, high-entropy/prefix secrets, IPv4/v6, phone, email + recursive JSONPath walker).
- `src/masking/`: Cryptographically deterministic HMAC-SHA256 pseudonymizer with format preservation (brand-preserving Luhn CC, MOD-97 IBAN, punctuation-preserving phone, non-zero `date_shift`, bounded `numeric_noise`, partial mask, hash token, JSONPath mutation).
- `src/graph/`: Directed FK graph, Kahn topological sorting, cycle detection, deterministic SplitMix64 sampling (`deterministic_sample_indices`).
- `src/engines/`:
  - `sqlite.rs`: Bundled `rusqlite`, schema/FK introspection, bidirectional fixed-point closure, chunked WAL transactions, SQLite -> SQL dump export.
  - `sqldump.rs`: State-machine DDL & multi-tuple INSERT parser/emitter, `.sql -> .sql` and `.sql -> .db` conversion, FK violation checker.
  - `tabular.rs`: Streaming CSV/TSV/JSONL + Mixed Directory engine with cross-file `[relations]` FK closure.
- `src/verify/`: Forensic canary leak verification, FK verification, SARIF 2.1.0, Markdown, and self-contained Interactive HTML Audit Dashboard (`html_report.rs`).
- `src/mcp/`: JSON-RPC 2.0 `stdio` MCP server exposing `veilseed_scan`, `veilseed_preview`, `veilseed_run`, `veilseed_verify`.
- `src/demo.rs` & `src/doctor.rs`: Instant multi-table realistic DB generator + runtime diagnostics.

## Engineering Bug Fixes Resolved During Phase 3 Verification
1. Fixed `date_shift` zero-offset edge case (`offset == 0` 1-in-181 chance left original date untouched; now guarantees non-zero shift).
2. Filtered overlapping calendar/geo quasi-identifiers (`DateOfBirth`, `City`, `PostalCode`, `GeoCoordinate`) from global cross-row substring canary matching so shifted dates colliding with unrelated users' dates do not trigger false leak alerts.
3. Shared `TablePreview` type alias in `src/engines/mod.rs` to satisfy strict `clippy::type-complexity`.

## Next Steps (Phase 4)
1. Measure baseline performance on 100k-row SQLite dataset (`demo --users 25000`).
2. **Upgrade Iteration 1:** Upgrade `verify` canary scanning from nested substring loops to an O(N) `aho-corasick` multi-pattern automaton + extend canary extraction to SQL dumps/JSONL/Directory + optimize SQLite prepared statement reuse.
3. **Upgrade Iteration 2:** Add column-level Statistical Fidelity Auditing (NULL ratio delta, cardinality ratio, numeric mean/min/max drift), add `veilseed graph` topology command (Mermaid/DOT/JSON), upgrade `veilseed diff`, and add full `assert_cmd` binary CLI + adversarial tests.
