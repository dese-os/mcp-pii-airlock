#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! # mcp-pii-airlock
//!
//! Deterministic, local-first PII & secret redaction airlock plus tamper-evident
//! SHA-256 hash-chained audit log for Model Context Protocol (`MCP`) tool calls
//! and AI agent boundaries.
//!
//! Built with `#![forbid(unsafe_code)]` and strict checksum validation
//! (ISO 13616 MOD-97 IBAN, Luhn payment card, Turkish National ID dual-modulus)
//! to prevent false positives on UUIDs, timestamps, and source code.

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::OnceLock;

/// Categories of sensitive data scrubbed by the airlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionKind {
    Iban,
    PaymentCard,
    TrTckn,
    SecretToken,
    Jwt,
    PemPrivateKey,
    Email,
}

impl fmt::Display for RedactionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Iban => f.write_str("iban"),
            Self::PaymentCard => f.write_str("payment_card"),
            Self::TrTckn => f.write_str("tr_tckn"),
            Self::SecretToken => f.write_str("secret_token"),
            Self::Jwt => f.write_str("jwt"),
            Self::PemPrivateKey => f.write_str("pem_private_key"),
            Self::Email => f.write_str("email"),
        }
    }
}

/// Declarative runtime policy for the MCP airlock boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AirlockPolicy {
    /// Tool name glob patterns (`*` prefix/suffix wildcard) blocked fail-closed.
    pub denied_tools: Vec<String>,
    /// Redact checksum-verified IBANs (ISO 13616 MOD-97).
    pub redact_ibans: bool,
    /// Redact checksum-verified payment card numbers (Luhn 13-19 digits).
    pub redact_cards: bool,
    /// Redact checksum-verified 11-digit Turkish National IDs (TCKN).
    pub redact_tckn: bool,
    /// Redact cloud API keys, bearer/PAT tokens, JWTs, and PEM private keys.
    pub redact_secrets: bool,
    /// Optionally redact email addresses when strict PII isolation is desired.
    pub redact_emails: bool,
}

impl Default for AirlockPolicy {
    fn default() -> Self {
        Self {
            denied_tools: Vec::new(),
            redact_ibans: true,
            redact_cards: true,
            redact_tckn: true,
            redact_secrets: true,
            redact_emails: false,
        }
    }
}

/// Result of inspecting and scrubbing an MCP `tools/call` JSON-RPC payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AirlockOutcome {
    Allowed,
    Redacted {
        count: usize,
        kinds: Vec<RedactionKind>,
    },
    Blocked {
        tool: String,
        reason: String,
    },
}

/// Single tamper-evident audit entry (never stores unmasked PII or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub tool: String,
    pub outcome: String,
    pub redaction_count: usize,
    pub redaction_kinds: Vec<RedactionKind>,
    pub scrubbed_payload_sha256: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Error returned when a hash chain fails verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditVerifyError {
    InvalidSeq { expected: u64, found: u64 },
    BrokenPrevHash { seq: u64 },
    HashMismatch { seq: u64 },
}

impl fmt::Display for AuditVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSeq { expected, found } => {
                write!(f, "sequence mismatch: expected {expected}, found {found}")
            }
            Self::BrokenPrevHash { seq } => {
                write!(f, "broken prev_hash link at seq {seq}")
            }
            Self::HashMismatch { seq } => {
                write!(f, "entry_hash mismatch at seq {seq}")
            }
        }
    }
}

impl std::error::Error for AuditVerifyError {}

/// Append-only SHA-256 hash-chained audit ledger.
#[derive(Debug, Clone)]
pub struct AuditLedger {
    entries: Vec<AuditEntry>,
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLedger {
    pub const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Records a scrubbed payload and airlock decision without storing any raw PII.
    pub fn record(
        &mut self,
        tool: impl Into<String>,
        outcome: &AirlockOutcome,
        scrubbed_payload: &str,
    ) -> &AuditEntry {
        let seq = (self.entries.len() as u64) + 1;
        let prev_hash = self
            .entries
            .last()
            .map_or_else(|| Self::GENESIS_HASH.to_owned(), |e| e.entry_hash.clone());
        let payload_hash = sha256_hex(scrubbed_payload.as_bytes());
        let (outcome_label, redaction_count, redaction_kinds) = match outcome {
            AirlockOutcome::Allowed => ("allowed".to_owned(), 0, Vec::new()),
            AirlockOutcome::Redacted { count, kinds } => {
                ("redacted".to_owned(), *count, kinds.clone())
            }
            AirlockOutcome::Blocked { .. } => ("blocked".to_owned(), 0, Vec::new()),
        };
        let tool_name = tool.into();
        let entry_hash = compute_entry_hash(
            seq,
            &tool_name,
            &outcome_label,
            redaction_count,
            &redaction_kinds,
            &payload_hash,
            &prev_hash,
        );
        self.entries.push(AuditEntry {
            seq,
            tool: tool_name,
            outcome: outcome_label,
            redaction_count,
            redaction_kinds,
            scrubbed_payload_sha256: payload_hash,
            prev_hash,
            entry_hash,
        });
        // Safe: we just pushed one item right above.
        &self.entries[self.entries.len() - 1]
    }

    #[must_use]
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Verifies an ordered slice of audit entries against the genesis hash and per-entry SHA-256 chain.
    pub fn verify_chain(entries: &[AuditEntry]) -> Result<(), AuditVerifyError> {
        let mut expected_prev = Self::GENESIS_HASH.to_owned();
        for (idx, entry) in entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.seq != expected_seq {
                return Err(AuditVerifyError::InvalidSeq {
                    expected: expected_seq,
                    found: entry.seq,
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(AuditVerifyError::BrokenPrevHash { seq: entry.seq });
            }
            let recomputed = compute_entry_hash(
                entry.seq,
                &entry.tool,
                &entry.outcome,
                entry.redaction_count,
                &entry.redaction_kinds,
                &entry.scrubbed_payload_sha256,
                &entry.prev_hash,
            );
            if entry.entry_hash != recomputed {
                return Err(AuditVerifyError::HashMismatch { seq: entry.seq });
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok(())
    }
}

fn compute_entry_hash(
    seq: u64,
    tool: &str,
    outcome: &str,
    redaction_count: usize,
    kinds: &[RedactionKind],
    payload_sha256: &str,
    prev_hash: &str,
) -> String {
    let kinds_csv = kinds
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let canonical = format!(
        "{seq}|{tool}|{outcome}|{redaction_count}|{kinds_csv}|{payload_sha256}|{prev_hash}"
    );
    sha256_hex(canonical.as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Summary returned from scrubbing arbitrary text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubResult {
    pub text: String,
    pub count: usize,
    pub kinds: Vec<RedactionKind>,
}

/// Validates an ISO 13616 IBAN using MOD-97 arithmetic (`iban mod 97 == 1`).
#[must_use]
pub fn is_valid_iban(candidate: &str) -> bool {
    let compact: String = candidate
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if compact.len() < 15 || compact.len() > 34 {
        return false;
    }
    let bytes = compact.as_bytes();
    if !(bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit())
    {
        return false;
    }
    if !bytes.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    let mut rem: u32 = 0;
    for &b in bytes[4..].iter().chain(&bytes[..4]) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else {
            let val = u32::from(b - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    rem == 1
}

/// Validates a 13-to-19-digit payment card number using the Luhn checksum.
#[must_use]
pub fn is_valid_luhn_card(candidate: &str) -> bool {
    let digits: Vec<u32> = candidate
        .chars()
        .filter(char::is_ascii_digit)
        .filter_map(|c| c.to_digit(10))
        .collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10 == 0
}

/// Validates an 11-digit Turkish National ID (TCKN) with official dual-modulus checksums.
#[must_use]
pub fn is_valid_tr_tckn(candidate: &str) -> bool {
    let digits: Vec<i32> = candidate
        .chars()
        .filter_map(|c| c.to_digit(10).map(|d| d as i32))
        .collect();
    if digits.len() != 11 || candidate.len() != 11 || digits[0] == 0 {
        return false;
    }
    let odd_sum: i32 = digits[0] + digits[2] + digits[4] + digits[6] + digits[8];
    let even_sum: i32 = digits[1] + digits[3] + digits[5] + digits[7];
    let d10 = (odd_sum * 7 - even_sum).rem_euclid(10);
    if d10 != digits[9] {
        return false;
    }
    let total_first_10: i32 = digits[..10].iter().sum();
    (total_first_10 % 10) == digits[10]
}

fn compile_regex(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

fn pem_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| {
        compile_regex(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
    })
    .as_ref()
}

fn secret_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| {
        compile_regex(
            r"(?x)
            \b(?:AKIA|ASIA)[0-9A-Z]{16}\b
            |\bgh[pousr]_[A-Za-z0-9]{20,}\b
            |\bgithub_pat_[A-Za-z0-9_]{22,}\b
            |\bxox[baprs]-[A-Za-z0-9-]{10,}\b
            |\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b
            |\bsk-[A-Za-z0-9_-]{20,}\b
            ",
        )
    })
    .as_ref()
}

fn jwt_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| {
        compile_regex(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
    })
    .as_ref()
}

fn iban_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| compile_regex(r"\b[A-Za-z]{2}[0-9]{2}(?:[ ]?[A-Za-z0-9]{2,4}){3,8}\b"))
        .as_ref()
}

fn card_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| compile_regex(r"\b(?:[0-9][ -]?){12,18}[0-9]\b"))
        .as_ref()
}

fn tckn_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| compile_regex(r"\b[1-9][0-9]{10}\b"))
        .as_ref()
}

fn email_regex() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| compile_regex(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"))
        .as_ref()
}

/// Scrubs PII and credentials from plain text according to `policy`.
#[must_use]
pub fn scrub_text(input: &str, policy: &AirlockPolicy) -> ScrubResult {
    let mut text = input.to_owned();
    let mut count = 0usize;
    let mut kinds = BTreeSet::new();

    if policy.redact_secrets {
        if let Some(re) = pem_regex() {
            text = re
                .replace_all(&text, |_: &regex::Captures<'_>| {
                    count += 1;
                    kinds.insert(RedactionKind::PemPrivateKey);
                    "[REDACTED:PEM_KEY]".to_owned()
                })
                .into_owned();
        }
        if let Some(re) = jwt_regex() {
            text = re
                .replace_all(&text, |_: &regex::Captures<'_>| {
                    count += 1;
                    kinds.insert(RedactionKind::Jwt);
                    "[REDACTED:JWT]".to_owned()
                })
                .into_owned();
        }
        if let Some(re) = secret_regex() {
            text = re
                .replace_all(&text, |_: &regex::Captures<'_>| {
                    count += 1;
                    kinds.insert(RedactionKind::SecretToken);
                    "[REDACTED:SECRET]".to_owned()
                })
                .into_owned();
        }
    }

    if policy.redact_ibans {
        if let Some(re) = iban_regex() {
            text = re
                .replace_all(&text, |caps: &regex::Captures<'_>| {
                    let raw = &caps[0];
                    // If a spaced match swallowed a trailing short word (e.g. "DE89...00 card"),
                    // shrink by space-separated tokens so valid IBAN prefixes are still redacted.
                    let mut end = raw.len();
                    loop {
                        let candidate = &raw[..end];
                        if is_valid_iban(candidate) {
                            count += 1;
                            kinds.insert(RedactionKind::Iban);
                            let cc: String = candidate
                                .chars()
                                .filter(char::is_ascii_alphanumeric)
                                .take(2)
                                .map(|c| c.to_ascii_uppercase())
                                .collect();
                            let tail = &raw[end..];
                            return format!("[REDACTED:IBAN:{cc}**...****]{tail}");
                        }
                        if let Some(pos) = candidate.rfind(' ') {
                            end = pos;
                        } else {
                            return raw.to_owned();
                        }
                    }
                })
                .into_owned();
        }
    }

    if policy.redact_cards {
        if let Some(re) = card_regex() {
            text = re
                .replace_all(&text, |caps: &regex::Captures<'_>| {
                    let raw = &caps[0];
                    if is_valid_luhn_card(raw) {
                        let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
                        let last4 = &digits[digits.len().saturating_sub(4)..];
                        count += 1;
                        kinds.insert(RedactionKind::PaymentCard);
                        format!("[REDACTED:CARD:****{last4}]")
                    } else {
                        raw.to_owned()
                    }
                })
                .into_owned();
        }
    }

    if policy.redact_tckn {
        if let Some(re) = tckn_regex() {
            text = re
                .replace_all(&text, |caps: &regex::Captures<'_>| {
                    let raw = &caps[0];
                    if is_valid_tr_tckn(raw) {
                        count += 1;
                        kinds.insert(RedactionKind::TrTckn);
                        "[REDACTED:TCKN:***]".to_owned()
                    } else {
                        raw.to_owned()
                    }
                })
                .into_owned();
        }
    }

    if policy.redact_emails {
        if let Some(re) = email_regex() {
            text = re
                .replace_all(&text, |_: &regex::Captures<'_>| {
                    count += 1;
                    kinds.insert(RedactionKind::Email);
                    "[REDACTED:EMAIL]".to_owned()
                })
                .into_owned();
        }
    }

    ScrubResult {
        text,
        count,
        kinds: kinds.into_iter().collect(),
    }
}

/// Recursively scrubs string values inside a JSON value without mutating non-string types.
pub fn scrub_json(value: &mut Value, policy: &AirlockPolicy) -> (usize, Vec<RedactionKind>) {
    let mut total = 0usize;
    let mut kinds = BTreeSet::new();
    scrub_json_inner(value, policy, &mut total, &mut kinds);
    (total, kinds.into_iter().collect())
}

fn scrub_json_inner(
    value: &mut Value,
    policy: &AirlockPolicy,
    total: &mut usize,
    kinds: &mut BTreeSet<RedactionKind>,
) {
    match value {
        Value::String(s) => {
            let res = scrub_text(s, policy);
            if res.count > 0 {
                *s = res.text;
                *total += res.count;
                for k in res.kinds {
                    kinds.insert(k);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_json_inner(item, policy, total, kinds);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                scrub_json_inner(v, policy, total, kinds);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Matches glob patterns supporting leading/trailing `*` wildcards (case-insensitive).
#[must_use]
pub fn pattern_matches(pattern: &str, name: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let target = name.trim().to_ascii_lowercase();
    if pat == "*" {
        return true;
    }
    match (pat.starts_with('*'), pat.ends_with('*')) {
        (true, true) if pat.len() >= 2 => target.contains(&pat[1..pat.len() - 1]),
        (true, false) => target.ends_with(&pat[1..]),
        (false, true) => target.starts_with(&pat[..pat.len() - 1]),
        _ => target == pat,
    }
}

/// Inspects an MCP JSON-RPC `tools/call` payload against `policy`, blocking denied tools
/// fail-closed and scrubbing arguments/results in-place.
pub fn inspect_mcp_call(payload: &mut Value, policy: &AirlockPolicy) -> AirlockOutcome {
    let tool_name = payload
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    if let Some(matched) = policy
        .denied_tools
        .iter()
        .find(|pat| pattern_matches(pat, &tool_name))
    {
        return AirlockOutcome::Blocked {
            tool: tool_name,
            reason: format!("tool matches denied policy rule `{matched}`"),
        };
    }

    let (count, kinds) = scrub_json(payload, policy);
    if count > 0 {
        AirlockOutcome::Redacted { count, kinds }
    } else {
        AirlockOutcome::Allowed
    }
}
