# AGENTS.md — Contributor & AI Agent Guardrails

1. **Zero Unsafe Rust:** `#![forbid(unsafe_code)]` is enforced at crate level (`Cargo.toml`, `src/lib.rs`, `src/main.rs`). Never introduce `unsafe` blocks.
2. **No Panics on Untrusted Payloads:** `clippy::unwrap_used` and `clippy::expect_used` are denied. Malformed JSON, partial IBANs, or corrupted audit chains must return explicit `Result` errors or fail closed.
3. **Zero False Positives Without Checksums:** Never add unverified numeric regexes for IBANs, cards, or national IDs—every numeric detector must enforce its official mathematical checksum (`MOD-97`, `Luhn`, etc.).
4. **Zero Real PII or Secrets in Tests:** Use only public ISO/TCMB/Luhn synthetic test vectors (`DE89370400440532013000`, `4532015112830366`, `10000000146`) and dynamically constructed fake token strings.
5. **Pre-Commit Verification:** Always run `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test --all-targets`.
