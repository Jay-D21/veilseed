# VeilSeed — Build & Test Log

## Toolchain Environment
- OS: Windows (`x86_64-pc-windows-gnu` via WinLibs MinGW64 `gcc.exe`)
- Rust: `rustc 1.98.1` / `cargo 1.98.1`
- Bundled SQLite: `3.46.0` (`rusqlite 0.32`)
- Git: `2.55.0.windows.3` / `gh` authenticated as `Jay-D21`

## Build & Test Runs

### Run 1 — Initial Baseline Audit (`2026-12-09`)
- **Action:** Inspected Phase 2 scaffold and ran `cargo test` + `cargo clippy --all-targets -- -D warnings`.
- **Findings:**
  - Initial integration tests: 7/7 passed after minor borrow/type fixes.
  - `cargo clippy --all-targets -- -D warnings` surfaced 11 lint errors (`needless_return`, `type_complexity`, `unnecessary_unwrap`, `lines_filter_map_ok`, `collapsible_if`, `needless_range_loop`, `manual_is_multiple_of`, `manual_contains`, `manual_range_patterns`, `unnecessary_sort_by`).
  - Functional audit discovered critical bugs:
    1. `is_valid_phone()` matched ISO dates (`1990-04-12`), causing `birth_date` columns to be misclassified as `Phone` instead of `DateOfBirth`.
    2. `date_shift()` could pick `offset == 0` and didn't support RFC3339 or `MM/DD/YYYY`.
    3. `sqldump.rs` `CREATE TABLE` regex failed when trailing table options (`ENGINE=InnoDB`, `WITHOUT ROWID`) existed, and hardcoded `foreign_key_violations: 0`.
    4. `verify/mod.rs` only extracted extra canaries for SQLite and CSV, ignoring SQL dumps, JSONL, directories, and nested JSON scalars; `[REDACTED]` sentinels could also trip column-context hints.

### Run 2 — Phase 3 Complete Verification (`2026-12-09`)
- **Fixes Applied:**
  - Fixed `is_valid_phone()` date/UUID exclusion, upgraded `is_valid_jwt()` to decode base64url headers, expanded `detect_secret_token()`, ignored `[REDACTED]`/`****` sentinels.
  - Added balanced-parenthesis `CREATE TABLE` parser, real `count_dump_fk_violations`, seeded SplitMix64 sampling across all engines, `--in-place --yes-i-am-sure`, enhanced `diff`, polyglot `veilseed_preview` in MCP, interactive FK topology inspector & null-drift fidelity in HTML report.
- **Commands:**
  - `cargo test`: **7 passed, 0 failed** (`0.95s`).
  - `cargo clippy --all-targets -- -D warnings`: **0 warnings, 0 errors**.

### Run 3 — Phase 4 Upgrade Iteration 1 (`2026-12-09`, commit `62d155d`)
- **Upgrades:** Two-phase FK frontier closure, Aho-Corasick multi-pattern canary verifier, `MaskMemo` + `UNIQUE` collision guard, RFC 6598/5737 safe IPv4 synthesis.

### Run 4 — Phase 4 Final Audit, Fixes & Verification (`2026-12-17`)
- **Issues Found & Fixed:**
  1. `tests/integration_tests.rs:263`: `VeilPolicy` struct literal missing `custom_rules` field after adding `[[custom_rules]]` config support. Fixed.
  2. `src/engines/sqlite.rs:734`: Dead code warning on unused `transform_sqlite_value` helper (superseded by `transform_sqlite_value_cached`). Removed.
  3. `src/engines/sqldump.rs:64`: `clippy::unnecessary_filter_map` on `split_sql_statements`. Simplified to `.map(...)`.
  4. `src/engines/sqldump.rs:1185`: `parse_pg_copy_field` could emit leading-zero strings (e.g., ZIP `"02139"`) or `"NaN"`/`"Infinity"` as unquoted `SqlVal::Raw`. Added leading-zero guard and `f.is_finite()` check so they remain `SqlVal::Quoted`.
- **Checks Executed After Final Edit:**
  - `cargo fmt --all -- --check`: **0 diffs, exited 0**.
  - `cargo clippy --all-targets -- -D warnings`: **0 warnings, 0 errors, exited 0**.
  - `cargo test --all-targets`:
    - `tests/cli_tests.rs`: **3 passed, 0 failed** (`cli_mcp_stdio_roundtrip`, `cli_verify_detects_tampered_leak_and_exits_2`, `cli_full_workflow_and_exit_codes`).
    - `tests/integration_tests.rs`: **10 passed, 0 failed** (including `test_adversarial_cycles_nulls_unicode_corrupt_json_and_empty_tables`, `test_custom_rules_and_mask_overrides`, `test_postgresql_copy_from_stdin_dump_subset_and_verify`, `test_mixed_directory_cross_file_fk_subsetting`, `test_mcp_server_privacy_guarantees`).
  - `cargo build --release`: **Succeeded in 1m 11s** (`target/release/veilseed.exe` = **5,926,912 bytes** / ~5.65 MB stripped LTO binary).
  - `veilseed.exe doctor`: SQLite `3.46.0 (bundled)`, Temp I/O `OK`.

### Release Benchmark (`2026-12-17` — 25,000 Users / 100,012 Total Rows)
Generated with `veilseed demo --users 25000` (6 tables: `organizations`, `users` [25k], `employees` [self-referential FK], `products`, `orders` [50k], `support_tickets` [25k nested JSON payloads with email/phone/IP/`sk_live_demo_*` secret]):
- `veilseed scan --format json`: **53.1 ms** wall time.
- `veilseed run` (full 100,012 rows, 16 masked columns + 25,000 JSON payloads scrubbed): **455 ms** internal (`541.1 ms` wall time, **~220k rows/sec**), **0 FK violations**.
- `veilseed run --root users --percent 10` (100,012 → 10,008 rows FK-safe closure + masking): **220 ms** internal (`283.2 ms` wall time), **0 FK violations**.
- `veilseed verify --format html` (Aho-Corasick canary leak check + residual PII scan + FK check + numeric/null fidelity + self-contained HTML dashboard): **112.9 ms** wall time, **0 canary leaks**.
