use mcp_pii_airlock::{
    inspect_mcp_call, is_valid_iban, is_valid_luhn_card, is_valid_tr_tckn, pattern_matches,
    scrub_text, AirlockOutcome, AirlockPolicy, AuditLedger, RedactionKind,
};
use serde_json::json;

fn fake_ghp_token() -> String {
    format!("{}{}", "ghp_", "A".repeat(36))
}

fn fake_aws_key() -> String {
    format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE")
}

fn fake_stripe_like_key() -> String {
    format!("{}{}", "sk_live_", "TestVector00000000000000")
}

fn fake_jwt() -> String {
    let header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
    let payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3RVc2VyIn0";
    let sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    format!("{header}.{payload}.{sig}")
}

#[test]
fn validates_iso_13616_ibans_strictly() {
    // Public standard ISO / TCMB test vectors only.
    assert!(is_valid_iban("DE89 3704 0044 0532 0130 00"));
    assert!(is_valid_iban("TR330006100519786457841326"));
    // Mutated check digit fails MOD-97.
    assert!(!is_valid_iban("DE88 3704 0044 0532 0130 00"));
    assert!(!is_valid_iban("TR340006100519786457841326"));
}

#[test]
fn validates_luhn_cards_strictly() {
    assert!(is_valid_luhn_card("4532015112830366"));
    assert!(!is_valid_luhn_card("4532015112830367"));
    // UUID-like or invoice numbers should not trigger false positives if Luhn fails.
    assert!(!is_valid_luhn_card("12345678901234"));
}

#[test]
fn validates_tr_tckn_dual_modulus() {
    assert!(is_valid_tr_tckn("10000000146"));
    assert!(!is_valid_tr_tckn("10000000147"));
    assert!(!is_valid_tr_tckn("01234567890"));
}

#[test]
fn scrubs_iban_card_tckn_and_ignores_invalid_ids() {
    let policy = AirlockPolicy::default();
    let raw = "Pay TR33 0006 1005 1978 6457 8413 26, card 4532 0151 1283 0366, id 10000000146, keep ref 12345678901";
    let res = scrub_text(raw, &policy);
    assert_eq!(res.count, 3);
    assert!(res.text.contains("[REDACTED:IBAN:TR**...****]"));
    assert!(res.text.contains("[REDACTED:CARD:****0366]"));
    assert!(res.text.contains("[REDACTED:TCKN:***]"));
    assert!(res.text.contains("keep ref 12345678901"));
    assert!(!res.text.contains("8413 26"));
    assert!(!res.text.contains("10000000146"));
}

#[test]
fn scrubs_secrets_jwt_and_pem_without_corrupting_text() {
    let policy = AirlockPolicy::default();
    let ghp = fake_ghp_token();
    let aws = fake_aws_key();
    let sk = fake_stripe_like_key();
    let jwt = fake_jwt();
    let pem = concat!(
        "-----BEGIN ",
        "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END ",
        "PRIVATE KEY-----"
    );
    let raw = format!("tokens: {ghp} {aws} {sk} jwt={jwt} key={pem}");
    let res = scrub_text(&raw, &policy);
    assert_eq!(res.count, 5);
    assert!(res.kinds.contains(&RedactionKind::SecretToken));
    assert!(res.kinds.contains(&RedactionKind::Jwt));
    assert!(res.kinds.contains(&RedactionKind::PemPrivateKey));
    assert!(!res.text.contains(&ghp));
    assert!(!res.text.contains(&aws));
    assert!(!res.text.contains(&sk));
    assert!(!res.text.contains(&jwt));
    assert!(!res.text.contains("MIIEvQIBADAN"));
}

#[test]
fn email_redaction_respects_policy_toggle() {
    let text = "Contact billing@example.org for invoice INV-2026";
    let default_policy = AirlockPolicy::default();
    assert_eq!(scrub_text(text, &default_policy).count, 0);

    let strict_policy = AirlockPolicy {
        redact_emails: true,
        ..AirlockPolicy::default()
    };
    let res = scrub_text(text, &strict_policy);
    assert_eq!(res.count, 1);
    assert_eq!(res.text, "Contact [REDACTED:EMAIL] for invoice INV-2026");
}

#[test]
fn inspects_nested_mcp_tools_call_and_blocks_denied_patterns() {
    let policy = AirlockPolicy {
        denied_tools: vec!["db.drop_*".to_owned(), "shell.*".to_owned()],
        ..AirlockPolicy::default()
    };

    let mut blocked_call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "db.drop_table",
            "arguments": { "table": "tenants" }
        }
    });
    let outcome = inspect_mcp_call(&mut blocked_call, &policy);
    assert!(matches!(outcome, AirlockOutcome::Blocked { .. }));

    let mut safe_call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "crm.create_quote",
            "arguments": {
                "customer": "Acme Corp",
                "iban": "DE89370400440532013000",
                "nested": [fake_aws_key(), 42, true]
            }
        }
    });
    let outcome2 = inspect_mcp_call(&mut safe_call, &policy);
    assert!(matches!(
        outcome2,
        AirlockOutcome::Redacted { count: 2, .. }
    ));
    assert_eq!(
        safe_call["params"]["arguments"]["iban"],
        json!("[REDACTED:IBAN:DE**...****]")
    );
    assert_eq!(
        safe_call["params"]["arguments"]["nested"][0],
        json!("[REDACTED:SECRET]")
    );
    assert_eq!(safe_call["params"]["arguments"]["nested"][1], json!(42));
}

#[test]
fn glob_pattern_matching_covers_exact_prefix_suffix_and_contains() {
    assert!(pattern_matches("*", "anything"));
    assert!(pattern_matches("shell.*", "shell.exec"));
    assert!(pattern_matches("*.delete", "records.delete"));
    assert!(pattern_matches("*admin*", "sys_admin_panel"));
    assert!(!pattern_matches("shell.*", "crm.read"));
}

#[test]
fn audit_ledger_verifies_hash_chain_and_detects_tampering() {
    let policy = AirlockPolicy::default();
    let mut call1 = json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": { "name": "crm.list", "arguments": { "limit": 10 } }
    });
    let o1 = inspect_mcp_call(&mut call1, &policy);

    let mut call2 = json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": { "name": "finance.wire", "arguments": { "iban": "DE89370400440532013000" } }
    });
    let o2 = inspect_mcp_call(&mut call2, &policy);

    let mut ledger = AuditLedger::new();
    ledger.record("crm.list", &o1, &call1.to_string());
    ledger.record("finance.wire", &o2, &call2.to_string());
    assert!(AuditLedger::verify_chain(ledger.entries()).is_ok());

    let mut tampered = ledger.entries().to_vec();
    tampered[0].tool = "crm.export_all".to_owned();
    assert!(AuditLedger::verify_chain(&tampered).is_err());
}
