use crate::config::VeilPolicy;
use crate::engines::{
    detect_format, execute_run, generate_policy, scan_path, sqldump, sqlite, tabular, DataFormat,
};
use crate::masking::DeterministicMasker;
use crate::pii::{PiiCategory, PiiScanner};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

pub fn serve_stdio() -> anyhow::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(out, "{}", serde_json::to_string(&err_resp)?)?;
                out.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // Notifications have no id and require no response
        if id.is_none() {
            continue;
        }
        let id = id.unwrap();

        let response = match handle_request(method, params) {
            Ok(result) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            }),
            Err(err) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32603, "message": err.to_string() }
            }),
        };

        writeln!(out, "{}", serde_json::to_string(&response)?)?;
        out.flush()?;
    }

    Ok(())
}

pub fn handle_request(method: &str, params: Value) -> anyhow::Result<Value> {
    match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": { "listChanged": false }
            },
            "serverInfo": {
                "name": "veilseed",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "veilseed_scan",
                    "description": "Scan a local SQLite DB, SQL dump, CSV, TSV, JSONL, or directory for schema, foreign keys, and PII/secret risk WITHOUT exposing raw PII values.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string", "description": "Path to dataset file or directory" },
                            "sample_rows": { "type": "integer", "default": 500 },
                            "min_confidence": { "type": "number", "default": 0.45 }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "veilseed_preview",
                    "description": "Preview masked, privacy-safe rows from SQLite, SQL dump, CSV, TSV, or JSONL without exposing raw PII to the LLM context.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "table": { "type": "string", "description": "Table name (optional for single-file CSV/TSV/JSONL)" },
                            "limit": { "type": "integer", "default": 10 },
                            "key": { "type": "string", "description": "Optional HMAC pseudonymization key" }
                        },
                        "required": ["path"]
                    }
                },
                {
                    "name": "veilseed_run",
                    "description": "Create an FK-safe subsetted and deterministically anonymized copy of a dataset.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "source": { "type": "string" },
                            "target": { "type": "string" },
                            "policy_path": { "type": "string" },
                            "root": { "type": "string" },
                            "percent": { "type": "number" },
                            "limit": { "type": "integer" },
                            "key": { "type": "string" }
                        },
                        "required": ["source", "target"]
                    }
                },
                {
                    "name": "veilseed_verify",
                    "description": "Run post-scrub canary leak verification and FK integrity checks comparing source vs sanitized target.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "source": { "type": "string" },
                            "target": { "type": "string" },
                            "sample_rows": { "type": "integer", "default": 500 }
                        },
                        "required": ["source", "target"]
                    }
                }
            ]
        })),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|n| n.as_str())
                .ok_or_else(|| anyhow::anyhow!("Missing tool name"))?;
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let tool_json = call_tool(name, args)?;
            Ok(json!({
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string_pretty(&tool_json)?
                }]
            }))
        }
        _ => anyhow::bail!("Unsupported MCP method: {method}"),
    }
}

fn call_tool(name: &str, args: Value) -> anyhow::Result<Value> {
    match name {
        "veilseed_scan" => {
            let path_str = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("Missing 'path'"))?;
            let sample_rows = args
                .get("sample_rows")
                .and_then(|v| v.as_u64())
                .unwrap_or(500) as usize;
            let min_conf = args
                .get("min_confidence")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.45);
            let scanner = PiiScanner::new(min_conf, false);
            let (report, graph) = scan_path(Path::new(path_str), sample_rows, &scanner)?;
            Ok(json!({ "scan": report, "schema_graph": graph }))
        }
        "veilseed_preview" => {
            let path_str = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("Missing 'path'"))?;
            let p = Path::new(path_str);
            let fmt = detect_format(p)?;
            let default_table = tabular::table_name_from_path(p);
            let table = args
                .get("table")
                .and_then(|v| v.as_str())
                .unwrap_or(&default_table);
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
            let key = args
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("mcp-ephemeral-preview-key");

            let scanner = PiiScanner::new(0.45, false);
            let (report, _) = scan_path(p, 200, &scanner)?;
            let mut col_cats: HashMap<String, PiiCategory> = HashMap::new();
            for f in report.findings {
                if f.table == table && f.json_path.is_none() {
                    col_cats.insert(f.column, f.category);
                }
            }

            let masker = DeterministicMasker::new(key, None);
            let (cols, rows) = match fmt {
                DataFormat::Sqlite => sqlite::sample_rows_preview(p, table, limit)?,
                DataFormat::SqlDump => sqldump::sample_sqldump_preview(p, table, limit)?,
                DataFormat::Csv | DataFormat::Tsv | DataFormat::Jsonl => {
                    tabular::sample_tabular_preview(p, fmt, limit)?
                }
                DataFormat::Directory => {
                    anyhow::bail!(
                        "Pass a specific file path inside the directory to veilseed_preview"
                    )
                }
            };
            let safe_rows: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    let mut obj = serde_json::Map::new();
                    for (i, col_name) in cols.iter().enumerate() {
                        let v = match &r[i] {
                            None => Value::Null,
                            Some(raw) => {
                                if let Some(&cat) = col_cats.get(col_name) {
                                    Value::String(masker.mask_preview_category(raw, cat))
                                } else if let Ok(mut jv) = serde_json::from_str::<Value>(raw) {
                                    if jv.is_object() || jv.is_array() {
                                        masker.auto_scrub_json_value(&mut jv);
                                        jv
                                    } else {
                                        Value::String(raw.clone())
                                    }
                                } else {
                                    Value::String(raw.clone())
                                }
                            }
                        };
                        obj.insert(col_name.clone(), v);
                    }
                    Value::Object(obj)
                })
                .collect();

            Ok(json!({
                "table": table,
                "masked_columns": col_cats.keys().collect::<Vec<_>>(),
                "rows": safe_rows
            }))
        }
        "veilseed_run" => {
            let source = Path::new(
                args.get("source")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing 'source'"))?,
            );
            let target = Path::new(
                args.get("target")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing 'target'"))?,
            );
            let mut policy = if let Some(pp) = args.get("policy_path").and_then(|v| v.as_str()) {
                VeilPolicy::from_file(Path::new(pp))?
            } else {
                generate_policy(source, 500)?
            };
            if let Some(root) = args.get("root").and_then(|v| v.as_str()) {
                policy.subset = Some(crate::config::SubsetPolicy {
                    root: root.to_string(),
                    percent: args.get("percent").and_then(|v| v.as_f64()),
                    limit: args
                        .get("limit")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize),
                    where_clause: None,
                    include_upstream: true,
                    include_downstream: true,
                    seed: 42,
                });
            }
            let key = args
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("veilseed-mcp-key");
            let masker = DeterministicMasker::new(key, policy.global.default_email_domain.clone());
            let summary = execute_run(source, target, &policy, &masker)?;
            Ok(serde_json::to_value(summary)?)
        }
        "veilseed_verify" => {
            let source = Path::new(
                args.get("source")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing 'source'"))?,
            );
            let target = Path::new(
                args.get("target")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("Missing 'target'"))?,
            );
            let sample_rows = args
                .get("sample_rows")
                .and_then(|v| v.as_u64())
                .unwrap_or(500) as usize;
            let report = crate::verify::verify_sanitization(source, target, sample_rows)?;
            Ok(serde_json::to_value(report)?)
        }
        _ => anyhow::bail!("Unknown MCP tool: {name}"),
    }
}
