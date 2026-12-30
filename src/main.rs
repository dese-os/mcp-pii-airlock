#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod mcp_server;

use mcp_pii_airlock::{
    inspect_mcp_call, scrub_text, AirlockOutcome, AirlockPolicy, AuditEntry, AuditLedger,
};
use serde_json::Value;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process;

fn print_usage() {
    eprintln!(
        "mcp-pii-airlock v{}\n\
         Usage:\n  \
           mcp-pii-airlock serve [--deny-tool <pattern>]... [--redact-emails] [--audit-log <path>]\n  \
           mcp-pii-airlock scrub [--input <path>] [--deny-tool <pattern>]... [--redact-emails]\n  \
           mcp-pii-airlock verify-chain <audit.jsonl>",
        env!("CARGO_PKG_VERSION")
    );
}

fn read_input(path: Option<&str>) -> Result<String, String> {
    if let Some(p) = path {
        fs::read_to_string(p).map_err(|e| format!("failed to read `{p}`: {e}"))
    } else {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    }
}

fn cmd_scrub(args: &[String]) -> i32 {
    let mut input_path: Option<String> = None;
    let mut policy = AirlockPolicy::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                if i + 1 >= args.len() {
                    eprintln!("error: --input requires a path");
                    return 1;
                }
                input_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--deny-tool" => {
                if i + 1 >= args.len() {
                    eprintln!("error: --deny-tool requires a pattern");
                    return 1;
                }
                policy.denied_tools.push(args[i + 1].clone());
                i += 2;
            }
            "--redact-emails" => {
                policy.redact_emails = true;
                i += 1;
            }
            other => {
                eprintln!("error: unknown flag `{other}`");
                print_usage();
                return 1;
            }
        }
    }

    let raw = match read_input(input_path.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    if let Ok(mut json_val) = serde_json::from_str::<Value>(&raw) {
        let outcome = inspect_mcp_call(&mut json_val, &policy);
        let serialized = serde_json::to_string_pretty(&json_val).unwrap_or_default();
        let mut ledger = AuditLedger::new();
        let tool = json_val
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("mcp_payload")
            .to_owned();
        let audit_rec = ledger.record(tool, &outcome, &serialized);
        eprintln!(
            "audit: {}",
            serde_json::to_string(audit_rec).unwrap_or_default()
        );
        match outcome {
            AirlockOutcome::Blocked { .. } => return 2,
            AirlockOutcome::Allowed | AirlockOutcome::Redacted { .. } => {
                println!("{serialized}");
                return 0;
            }
        }
    }

    let res = scrub_text(&raw, &policy);
    eprintln!(
        "redactions: {} ({})",
        res.count,
        res.kinds
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    println!("{}", res.text);
    0
}

fn cmd_verify_chain(args: &[String]) -> i32 {
    let Some(path) = args.first() else {
        eprintln!("error: verify-chain requires <audit.jsonl>");
        return 1;
    };
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read `{path}`: {e}");
            return 1;
        }
    };
    let mut entries = Vec::new();
    for (line_no, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<AuditEntry>(trimmed) {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                eprintln!("error: invalid JSON on line {}: {e}", line_no + 1);
                return 1;
            }
        }
    }
    match AuditLedger::verify_chain(&entries) {
        Ok(()) => {
            println!("OK: verified {} audit entries", entries.len());
            0
        }
        Err(e) => {
            eprintln!("FAIL: {e}");
            1
        }
    }
}

fn cmd_serve(args: &[String]) -> i32 {
    let mut policy = AirlockPolicy::default();
    let mut audit_log: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--deny-tool" => {
                if i + 1 >= args.len() {
                    eprintln!("error: --deny-tool requires a pattern");
                    return 1;
                }
                policy.denied_tools.push(args[i + 1].clone());
                i += 2;
            }
            "--redact-emails" => {
                policy.redact_emails = true;
                i += 1;
            }
            "--audit-log" => {
                if i + 1 >= args.len() {
                    eprintln!("error: --audit-log requires a path");
                    return 1;
                }
                audit_log = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("error: unknown flag `{other}`");
                print_usage();
                return 1;
            }
        }
    }
    mcp_server::run_stdio_server(mcp_server::ServerConfig { policy, audit_log })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("serve") => cmd_serve(&args[1..]),
        Some("scrub") => cmd_scrub(&args[1..]),
        Some("verify-chain") => cmd_verify_chain(&args[1..]),
        Some("-h" | "--help" | "help") | None => {
            print_usage();
            0
        }
        Some(other) => {
            eprintln!("error: unknown command `{other}`");
            print_usage();
            1
        }
    };
    process::exit(code);
}
