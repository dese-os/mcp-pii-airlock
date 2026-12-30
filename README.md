<div align="center">

# `mcp-pii-airlock`

**Deterministic, `#![forbid(unsafe_code)]` Rust PII & Secret Redaction Airlock + SHA-256 Hash-Chained Audit Log for Model Context Protocol (MCP) & AI Agents**

[![Release v0.1.0](https://img.shields.io/github/v/release/dese-os/mcp-pii-airlock?style=flat-square&color=1D4ED8&label=Release)](https://github.com/dese-os/mcp-pii-airlock/releases/tag/v0.1.0)
[![Tests](https://img.shields.io/badge/Tests-9%2F9%20Conformance-047857?style=flat-square)](tests/conformance.rs)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-1D4ED8?style=flat-square)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-090D16?style=flat-square&logo=rust)](Cargo.toml)
[![Safety](https://img.shields.io/badge/%23!%5Bforbid(unsafe__code)%5D-enforced-047857?style=flat-square)](src/lib.rs)
[![DESE OS](https://img.shields.io/badge/DESE%20OS-deseos.cloud-2563EB?style=flat-square)](https://deseos.cloud/en)

</div>

---

## Why `mcp-pii-airlock`?

AI coding assistants and business agents operating over **Model Context Protocol (`MCP`)** frequently inspect JSON-RPC `tools/call` payloads containing **IBANs, payment cards, national IDs, JWTs, or cloud API tokens**. Existing Python or LLM-based guardrails introduce heavyweight runtimes, sub-second-plus latency, non-determinism, or cloud proxy lock-in that breaks **GDPR / KVKK** data sovereignty.

`mcp-pii-airlock` enforces a deterministic, zero-cloud-dependency airlock in pure safe Rust:
- **Zero false positives on code/UUIDs:** Numeric PII detectors verify mathematical checksums (`ISO 13616 MOD-97`, `Luhn`, `Turkish TCKN dual-modulus`) before redacting.
- **Fail-closed tool policy:** Declarative `denied_tools` glob rules block destructive tools (e.g., `db.drop_*`, `shell.*`) before execution.
- **Tamper-evident audit ledger:** Generates an append-only `SHA-256` hash-chained JSONL trail logging payload digests—never raw PII.

---

## Architecture

```mermaid
flowchart LR
  Agent["AI Agent / MCP Client"] -->|"JSON-RPC tools/call"| Policy["Declarative Policy Gate<br/>(Fail-Closed Glob Rules)"]
  Policy -->|"Denied"| Block["Blocked (Exit 2)"]
  Policy -->|"Permitted"| Scrub["Checksum PII & Secret Scrubber<br/>(MOD-97 · Luhn · TCKN · JWT · Keys)"]
  Scrub -->|"Clean JSON"| Tool["MCP Server / External LLM"]
  Scrub -->|"Payload SHA-256"| Ledger["Hash-Chained Audit JSONL<br/>(Genesis -> Entry N)"]
```

---

## Checksum-Verified Detectors

| Category | Verification Rule | Redaction Output |
| :--- | :--- | :--- |
| **IBAN (EU & TR)** | ISO 13616 `MOD-97` (`iban mod 97 == 1`) | `[REDACTED:IBAN:TR**...****]` |
| **Payment Card** | 13–19 digit `Luhn` checksum | `[REDACTED:CARD:****0366]` |
| **Turkish National ID (`TCKN`)** | 11-digit official dual-modulus (`d1 != 0`) | `[REDACTED:TCKN:***]` |
| **Cloud & Dev Tokens** | `AKIA...`, `ghp_...`, `github_pat_...`, `sk_live_...`, `xox...` | `[REDACTED:SECRET]` |
| **JWT & Private Keys** | 3-segment `eyJ...` JWT & `-----BEGIN ... PRIVATE KEY-----` | `[REDACTED:JWT]` / `[REDACTED:PEM_KEY]` |
| **Email Addresses** *(opt-in)* | Strict `redact_emails = true` toggle | `[REDACTED:EMAIL]` |

---

## 30-Second Quickstart

### 1. CLI Airlock (`scrub` & `verify-chain`)

```bash
# Scrub an MCP tools/call JSON-RPC payload and block destructive tools
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"crm.wire","arguments":{"iban":"DE89370400440532013000"}}}' \
  | cargo run --quiet -- scrub --deny-tool "db.drop_*"
```

Output (`stdout`):
```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "method": "tools/call",
  "params": {
    "arguments": {
      "iban": "[REDACTED:IBAN:DE**...****]"
    },
    "name": "crm.wire"
  }
}
```

### 2. Rust Library

```rust
use mcp_pii_airlock::{inspect_mcp_call, AirlockPolicy, AuditLedger};
use serde_json::json;

let policy = AirlockPolicy {
    denied_tools: vec!["shell.*".into()],
    ..Default::default()
};

let mut payload = json!({
    "jsonrpc": "2.0",
    "method": "tools/call",
    "params": {
        "name": "crm.quote",
        "arguments": { "iban": "DE89370400440532013000" }
    }
});

let outcome = inspect_mcp_call(&mut payload, &policy);
let mut ledger = AuditLedger::new();
ledger.record("crm.quote", &outcome, &payload.to_string());
assert!(AuditLedger::verify_chain(ledger.entries()).is_ok());
```

---

## Verification & Schema

- **Policy Schema:** [schemas/airlock-policy.schema.json](schemas/airlock-policy.schema.json) (`JSON Schema 2020-12`)
- **Contributor Rules:** [AGENTS.md](AGENTS.md) (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`)
- **Run Checks Locally:**
  ```bash
  cargo fmt --all -- --check
  cargo clippy --all-targets -- -D warnings
  cargo test --all-targets
  ```

---

## Part of the DESE-Harness Sovereignty Initiative

`mcp-pii-airlock` is the standalone open-source policy and PII redaction boundary extracted from our **DESE-Harness** engineering architecture at **[DESE OS](https://deseos.cloud/en)** ([DESE Technology Engineering](https://dese.com.tr/)). It powers the foundational zero-PII inspection layer supporting our European data-sovereignty roadmap (including open-source MCP firewall tooling submitted to **NLnet Restack Fund**, Ref `2027-01-243`).

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) at your option.
