use mcp_pii_airlock::{
    inspect_mcp_call, scrub_text, AirlockOutcome, AirlockPolicy, AuditEntry, AuditLedger,
};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

pub struct ServerConfig {
    pub policy: AirlockPolicy,
    pub audit_log: Option<PathBuf>,
}

fn append_audit_line(path: &PathBuf, entry: &AuditEntry) -> Result<(), String> {
    let line = serde_json::to_string(entry)
        .map_err(|e| format!("failed to serialize audit entry: {e}"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("failed to open audit log `{}`: {e}", path.display()))?;
    writeln!(file, "{line}")
        .map_err(|e| format!("failed to append audit log `{}`: {e}", path.display()))
}

fn tools_schema() -> Value {
    json!({
        "tools": [
            {
                "name": "scrub_pii",
                "description": "Deterministically redact checksum-verified IBANs (ISO 13616 MOD-97), payment cards (Luhn), Turkish National IDs (TCKN), JWTs, PEM private keys, cloud API secrets, and optional email addresses. Appends a tamper-evident SHA-256 hash-chained audit record without storing raw PII.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "text": {
                            "type": "string",
                            "description": "Raw text to scrub before sending to an LLM or external tool."
                        },
                        "redact_emails": {
                            "type": "boolean",
                            "description": "Optional override to redact email addresses as well."
                        }
                    },
                    "required": ["text"],
                    "additionalProperties": false
                }
            },
            {
                "name": "inspect_tool_call",
                "description": "Inspect an MCP tool call against fail-closed denied_tools glob rules and scrub PII/secrets from its JSON arguments before execution.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool_name": {
                            "type": "string",
                            "description": "Target MCP tool name (e.g. crm.wire, db.drop_table)."
                        },
                        "arguments": {
                            "type": "object",
                            "description": "JSON arguments payload for the target tool."
                        },
                        "denied_tools": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Additional fail-closed tool glob patterns to block."
                        },
                        "redact_emails": {
                            "type": "boolean",
                            "description": "Optional override to redact email addresses inside arguments."
                        }
                    },
                    "required": ["tool_name", "arguments"],
                    "additionalProperties": false
                }
            },
            {
                "name": "verify_audit_chain",
                "description": "Verify integrity of an ordered array of mcp-pii-airlock AuditEntry records against the SHA-256 genesis hash chain.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "entries": {
                            "type": "array",
                            "description": "Ordered array of AuditEntry JSON objects from an audit JSONL log."
                        }
                    },
                    "required": ["entries"],
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn tool_text_result(payload: Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": is_error
    })
}

fn handle_scrub_pii(
    args: &Value,
    config: &ServerConfig,
    ledger: &mut AuditLedger,
) -> Result<Value, String> {
    let text = args
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string parameter `text`".to_owned())?;
    let mut policy = config.policy.clone();
    if let Some(flag) = args.get("redact_emails").and_then(Value::as_bool) {
        policy.redact_emails = flag;
    }
    let scrubbed = scrub_text(text, &policy);
    let outcome = if scrubbed.count > 0 {
        AirlockOutcome::Redacted {
            count: scrubbed.count,
            kinds: scrubbed.kinds.clone(),
        }
    } else {
        AirlockOutcome::Allowed
    };
    let entry = ledger.record("scrub_pii", &outcome, &scrubbed.text).clone();
    if let Some(ref path) = config.audit_log {
        let _ = append_audit_line(path, &entry);
    }
    Ok(tool_text_result(
        json!({
            "scrubbed_text": scrubbed.text,
            "redaction_count": scrubbed.count,
            "kinds": scrubbed.kinds,
            "audit_entry": entry
        }),
        false,
    ))
}

fn handle_inspect_tool_call(
    args: &Value,
    config: &ServerConfig,
    ledger: &mut AuditLedger,
) -> Result<Value, String> {
    let tool_name = args
        .get("tool_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required string parameter `tool_name`".to_owned())?;
    let arguments = args
        .get("arguments")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or_else(|| "missing required object parameter `arguments`".to_owned())?;

    let mut policy = config.policy.clone();
    if let Some(extra) = args.get("denied_tools").and_then(Value::as_array) {
        for item in extra {
            if let Some(pat) = item.as_str() {
                policy.denied_tools.push(pat.to_owned());
            }
        }
    }
    if let Some(flag) = args.get("redact_emails").and_then(Value::as_bool) {
        policy.redact_emails = flag;
    }

    let mut envelope = json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments
        }
    });
    let outcome = inspect_mcp_call(&mut envelope, &policy);
    let scrubbed_args = envelope
        .get("params")
        .and_then(|p| p.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let serialized = serde_json::to_string(&scrubbed_args).unwrap_or_default();
    let entry = ledger.record(tool_name, &outcome, &serialized).clone();
    if let Some(ref path) = config.audit_log {
        let _ = append_audit_line(path, &entry);
    }

    Ok(tool_text_result(
        json!({
            "tool_name": tool_name,
            "outcome": outcome,
            "scrubbed_arguments": scrubbed_args,
            "audit_entry": entry
        }),
        false,
    ))
}

fn handle_verify_audit_chain(args: &Value) -> Result<Value, String> {
    let entries_val = args
        .get("entries")
        .ok_or_else(|| "missing required array parameter `entries`".to_owned())?;
    let entries: Vec<AuditEntry> = serde_json::from_value(entries_val.clone())
        .map_err(|e| format!("invalid AuditEntry array: {e}"))?;
    match AuditLedger::verify_chain(&entries) {
        Ok(()) => Ok(tool_text_result(
            json!({
                "valid": true,
                "verified_count": entries.len()
            }),
            false,
        )),
        Err(err) => Ok(tool_text_result(
            json!({
                "valid": false,
                "error": err.to_string()
            }),
            false,
        )),
    }
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn dispatch_request(req: &Value, config: &ServerConfig, ledger: &mut AuditLedger) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    // Notifications (no id) must never produce a JSON-RPC response frame.
    let req_id = id?;

    let response = match method {
        "initialize" => {
            let client_ver = req
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "mcp-pii-airlock",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })
        }
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": tools_schema()
        }),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let tool_res = match tool_name {
                "scrub_pii" => handle_scrub_pii(&arguments, config, ledger),
                "inspect_tool_call" => handle_inspect_tool_call(&arguments, config, ledger),
                "verify_audit_chain" => handle_verify_audit_chain(&arguments),
                other => {
                    return Some(jsonrpc_error(
                        req_id,
                        -32602,
                        &format!("unknown tool: {other}"),
                    ))
                }
            };
            match tool_res {
                Ok(result) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result
                }),
                Err(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": tool_text_result(json!({ "error": msg }), true)
                }),
            }
        }
        other => jsonrpc_error(req_id, -32601, &format!("method not found: {other}")),
    };

    Some(response)
}

pub fn run_stdio_server(config: ServerConfig) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut ledger = AuditLedger::new();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("mcp-pii-airlock serve: stdin error: {e}");
                return 1;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_frame = jsonrpc_error(Value::Null, -32700, &format!("parse error: {e}"));
                if let Ok(s) = serde_json::to_string(&err_frame) {
                    let _ = writeln!(out, "{s}");
                    let _ = out.flush();
                }
                continue;
            }
        };
        if let Some(resp) = dispatch_request(&req, &config, &mut ledger) {
            if let Ok(s) = serde_json::to_string(&resp) {
                if writeln!(out, "{s}").is_err() || out.flush().is_err() {
                    return 0;
                }
            }
        }
    }
    0
}
