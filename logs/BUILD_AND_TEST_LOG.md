# VeilSeed — Build & Test Log

## Toolchain Environment
- OS: Windows (`x86_64-pc-windows-gnu` via WinLibs MinGW64 `gcc.exe`)
- Rust: `rustc 1.98.1 (48a229cea 2026-09-01)` / `cargo 1.98.1`
- Git: `2.55.0.windows.3` / `gh` authenticated as `Jay-D21`

## Run 1 — Initial `cargo check --all-targets`
- **Status:** Failed (3 compiler errors, 1 warning)
- **Errors:** Borrow error on `name_hint.map(...)` inside loop in `src/pii/mod.rs:200`, `&String` vs `&str` in `src/verify/mod.rs:266,301`, missing `DateTime` import in `src/masking/generators.rs:318`.
- **Fix:** Applied `.as_ref()`, fixed loop tuple bindings, added `chrono::DateTime`.

## Run 2 — `cargo fmt --all; cargo clippy --all-targets -- -D warnings; cargo test --all-targets`
- **Clippy Status:** 0 errors, 0 warnings (after resolving 11 lints and extracting `crate::engines::TablePreview`).
- **Test Status:** 5 passed, 2 failed (`test_mixed_directory_cross_file_fk_subsetting`, `test_sqlite_end_to_end_demo_scan_subset_verify_and_html`).
- **Root Causes Discovered:**
  1. `date_shift` allowed `offset == 0`, and `verify` matched overlapping calendar `birth_date` values globally across rows.
  2. Cross-file directory test assumed row index 0 was always selected under `seed = 1` instead of verifying whichever row SplitMix64 deterministically selected.
- **Fixes:** Enforced non-zero `date_shift` offset, restricted global string canary collection to direct PII/secret categories, and updated cross-file assertion to validate exact sampled user-to-order pseudonym consistency.

## Run 3 — Clean Phase 3 Baseline (`task-247`)
- `cargo fmt --all` -> PASS
- `cargo clippy --all-targets -- -D warnings` -> PASS (0 warnings)
- `cargo test --all-targets` -> **7/7 PASSED** in 1.58s:
  - `test_deterministic_masking_and_format_preservation` ... ok
  - `test_pii_validators_math_and_edge_cases` ... ok
  - `test_mixed_directory_cross_file_fk_subsetting` ... ok
  - `test_refuse_in_place_overwrite` ... ok
  - `test_mcp_server_privacy_guarantees` ... ok
  - `test_sqlite_end_to_end_demo_scan_subset_verify_and_html` ... ok
  - `test_sqldump_roundtrip_and_conversion` ... ok
