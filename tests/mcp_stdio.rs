#![deny(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

fn run_stdio_session(requests: &[Value], extra_args: &[&str]) -> Vec<Value> {
    let bin = env!("CARGO_BIN_EXE_mcp-pii-airlock");
    let mut cmd = Command::new(bin);
    cmd.arg("serve");
    for arg in extra_args {
        cmd.arg(arg);
    }
    let mut child = match cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn mcp-pii-airlock serve: {e}"),
    };
    {
        let Some(mut stdin) = child.stdin.take() else {
            panic!("missing stdin pipe");
        };
        for req in requests {
            let line = match serde_json::to_string(req) {
                Ok(s) => s,
                Err(e) => panic!("failed to serialize request: {e}"),
            };
            if let Err(e) = writeln!(stdin, "{line}") {
                panic!("failed to write request: {e}");
            }
        }
    }
    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("failed waiting on server: {e}"),
    };
    assert!(
        output.status.success(),
        "server exited {:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| match serde_json::from_str::<Value>(l) {
            Ok(v) => v,
            Err(e) => panic!("invalid JSON line `{l}`: {e}"),
        })
        .collect()
}

fn parse_tool_payload(resp: &Value) -> Value {
    let Some(text) = resp
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
    else {
        panic!("missing tool content text in {resp}");
    };
    match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => panic!("invalid tool payload JSON: {e}"),
    }
}

#[test]
fn initialize_ping_and_tools_list_follow_jsonrpc() {
    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }),
        // Notification (no id) must produce no response frame.
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "unknown/method" }),
    ];

    let responses = run_stdio_session(&requests, &[]);
    assert_eq!(responses.len(), 4);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        "mcp-pii-airlock"
    );
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));

    let tools = responses[2]["result"]["tools"]
        .as_array()
        .map_or(0, Vec::len);
    assert_eq!(tools, 3);
    assert_eq!(responses[3]["id"], 4);
    assert_eq!(responses[3]["error"]["code"], -32601);
}

#[test]
fn scrub_inspect_and_verify_chain_roundtrip_with_audit_log() {
    let tmp_log = std::env::temp_dir().join(format!(
        "mcp-pii-airlock-stdio-test-{}.jsonl",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_log);
    let tmp_str = tmp_log.to_string_lossy().into_owned();

    let requests = vec![
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "scrub_pii",
                "arguments": {
                    "text": "Wire to DE89370400440532013000 card 4111111111111111",
                    "redact_emails": false
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "inspect_tool_call",
                "arguments": {
                    "tool_name": "db.drop_customers",
                    "arguments": { "table": "customers" },
                    "denied_tools": ["db.drop_*"]
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "inspect_tool_call",
                "arguments": {
                    "tool_name": "crm.note",
                    "arguments": { "note": "safe note with email ops@example.org" },
                    "redact_emails": true
                }
            }
        }),
    ];

    let responses = run_stdio_session(&requests, &["--audit-log", &tmp_str]);
    assert_eq!(responses.len(), 3);

    let scrub_out = parse_tool_payload(&responses[0]);
    assert_eq!(scrub_out["redaction_count"], 2);
    let scrubbed_text = scrub_out["scrubbed_text"].as_str().unwrap_or("");
    assert!(!scrubbed_text.contains("DE89370400440532013000"));
    assert!(!scrubbed_text.contains("4111111111111111"));

    let blocked_out = parse_tool_payload(&responses[1]);
    assert_eq!(blocked_out["outcome"]["status"], "blocked");

    let email_out = parse_tool_payload(&responses[2]);
    assert_eq!(email_out["outcome"]["status"], "redacted");
    assert_eq!(
        email_out["scrubbed_arguments"]["note"],
        "safe note with email [REDACTED:EMAIL]"
    );

    // Now verify the persisted JSONL chain via the MCP tool itself.
    let raw_log = fs::read_to_string(&tmp_log).unwrap_or_default();
    let entries: Vec<Value> = raw_log
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert_eq!(entries.len(), 3);

    let verify_resp = run_stdio_session(
        &[json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "verify_audit_chain",
                "arguments": { "entries": entries }
            }
        })],
        &[],
    );
    let verify_out = parse_tool_payload(&verify_resp[0]);
    assert_eq!(verify_out["valid"], true);
    assert_eq!(verify_out["verified_count"], 3);

    let _ = fs::remove_file(&tmp_log);
}
