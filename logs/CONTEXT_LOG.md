# VeilSeed — Persistent Engineering Context Log

## Current Status
- **Phase:** Phase 1 Complete → Transitioning to Phase 2 (Architecture & Scaffold)
- **Repository:** `https://github.com/Jay-D21/veilseed`
- **Target Stack:** Rust (`stable-x86_64-pc-windows-gnu`, edition 2021) with bundled SQLite (`rusqlite`)

## Key Architectural Decisions So Far
1. **Why Rust?**
   - Single zero-dependency native binary distribution across Windows, Linux, and macOS.
   - Memory-safe, ultra-fast streaming for CSV/JSONL/SQL dumps and batched transactions for SQLite.
   - Bundled SQLite (`rusqlite` with `bundled` feature) removes any requirement for system `libsqlite3.so` or Docker.
2. **Core Differentiators:**
   - Dual-signal PII discovery (column semantics + mathematical validators like Luhn, MOD-97 IBAN, JWT 3-part decode, Shannon entropy, nested JSONPath traversal).
   - Bidirectional fixed-point FK graph closure for subsetting (upstream parents + downstream children + self-referential/cyclic FKs).
   - Cryptographically deterministic HMAC-SHA256 pseudonymization across SQLite, SQL dumps, CSV/TSV, and JSONL.
   - Post-scrub Canary Leak Verifier + Interactive HTML Audit Dashboard + SARIF 2.1.0 + Privacy-Preserving MCP Server (`veilseed mcp`).

## Module Plan
- `src/cli.rs` — Clap v4 CLI commands & flags
- `src/config.rs` — `veilseed.toml` policy schema & auto-generator (`init`)
- `src/pii/` — Detectors (Luhn, IBAN MOD-97, SSN, Email, Phone, IP, JWT, Secrets, Entropy, Name/Address heuristics, JSONPath walker)
- `src/masking/` — Deterministic HMAC-SHA256 PRNG & format-preserving synthesizers + date/numeric perturbation + JSONPath mutator
- `src/graph/` — FK & cross-file join dependency graph, cycle handling, bidirectional fixed-point subsetting closure
- `src/engines/` — Native engines for SQLite, SQL Dump (DDL + INSERT parser/emitter), CSV/TSV, JSONL/NDJSON, and Mixed Directory
- `src/verify/` — Canary leak scanner, FK integrity verifier, statistical fidelity scorer, HTML/JSON/Markdown/SARIF report renderers
- `src/mcp/` — JSON-RPC 2.0 `stdio` MCP server exposing `veilseed_scan`, `veilseed_preview`, `veilseed_run`, `veilseed_verify`
- `src/demo.rs` & `src/doctor.rs` — Instant realistic sample DB generator & environment diagnostics

## Next Steps
1. Initialize GitHub repo `Jay-D21/veilseed` and push Phase 1 docs.
2. Author `ARCHITECTURE.md` and `Cargo.toml` scaffold, verify `cargo check` compiles cleanly with `rusqlite` bundled.
