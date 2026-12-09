# VeilSeed — Build & Test Log

## Toolchain Environment
- OS: Windows (`x86_64-pc-windows-gnu` via WinLibs MinGW64 `gcc.exe`)
- Rust: `rustc 1.98.1` / `cargo 1.98.1`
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
