# Contributing to VeilSeed

Thank you for your interest in contributing to **VeilSeed**!

## Development Setup
1. Install Rust (`stable` toolchain via [rustup.rs](https://rustup.rs/)).
2. Clone the repository:
   ```bash
   git clone https://github.com/Jay-D21/veilseed.git
   cd veilseed
   ```
3. Run tests and static checks:
   ```bash
   cargo clippy --all-targets -- -D warnings
   cargo test
   ```

## Pull Request Guidelines
- Follow semantic commit messages (`feat:`, `fix:`, `perf:`, `test:`, `docs:`).
- Ensure `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` pass cleanly.
- Add unit or integration tests for any new PII detector, masking strategy, or format adapter.
- Never commit real customer PII or production datasets into tests or examples.
