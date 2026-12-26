//! Closed, read-only MCP JSON-RPC handler for local stdio. The transport owns
//! message framing and byte admission; this module additionally bounds each
//! artifact and structured result. No tool can open a file, contact a target,
//! invoke a command, or read ambient credentials.
//!
//! Supports the 2025-11-25 and 2025-06-18 handshake protocols. In particular,
//! this is not the newer stateless 2026-07-28 discover protocol; an unsupported
//! requested version receives our latest supported handshake version per
//! https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle
//! Both supported versions allow structured content and its text equivalent.

use serde::Serialize;
use serde_json::{Map, Value, json};

pub const PROTOCOL_VERSION: &str = "2025-11-25";
const OLDER_PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_ID_BYTES: usize = 128;
const MAX_METHOD_BYTES: usize = 128;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BROWSER_BYTES: usize = 16 * 1024;
const MAX_ADVISORY_BYTES: usize = 256 * 1024;
const MAX_SOURCE_BYTES: usize = 256 * 1024;
const MAX_INDICATOR_BYTES: usize = 64 * 1024;
const MAX_RESULT_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy)]
enum Tool {
    Catalog,
    Headers,
    Browser,
    Advisories,
    SqlSource,
    JsSource,
    TsSource,
    TsxSource,
    JavaSource,
    PhpSource,
    Indicators,
}
const TOOLS: [Tool; 11] = [
    Tool::Catalog,
    Tool::Headers,
    Tool::Browser,
    Tool::Advisories,
    Tool::SqlSource,
    Tool::JsSource,
    Tool::TsSource,
    Tool::TsxSource,
    Tool::JavaSource,
    Tool::PhpSource,
    Tool::Indicators,
];

struct Input {
    key: &'static str,
    bytes: usize,
    description: &'static str,
}

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Self::Catalog => "catalog",
            Self::Headers => "analyze_headers",
            Self::Browser => "analyze_browser",
            Self::Advisories => "analyze_advisories",
            Self::SqlSource => "review_python_sql",
            Self::JsSource => "review_javascript_sql",
            Self::TsSource => "review_typescript_sql",
            Self::TsxSource => "review_tsx_sql",
            Self::JavaSource => "review_java_sql",
            Self::PhpSource => "review_php_sql",
            Self::Indicators => "summarize_indicators",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Catalog => {
                "Read the static AuditGlass rule registry and observation descriptions."
            }
            Self::Headers => {
                "Review one supplied complete response header block or coverage-aware filtered JSON; no request is sent. Cookie values, header contents and names are not reproduced. Findings are observations, not proof of vulnerability."
            }
            Self::Browser => {
                "Review the supplied aggregate browser inventory. Does not open a browser, a URL or a profile."
            }
            Self::Advisories => {
                "Compare supplied component/version and advisory metadata using exact strings; returns aggregate observations, not a vulnerability or exploitability verdict."
            }
            Self::SqlSource => {
                "Review local Python source syntax for candidate SQL construction sites. Does not execute, import, trace or reproduce source. Findings are not proof of SQL injection."
            }
            Self::JsSource
            | Self::TsSource
            | Self::TsxSource
            | Self::JavaSource
            | Self::PhpSource => {
                "Review explicitly supplied source syntax for candidate SQL-style calls. Does not execute, import, trace or reproduce source; no data-flow or exploitability verdict."
            }
            Self::Indicators => {
                "Count unique syntactically recognized IP, ASCII domain and SHA-256 indicators in the supplied text; no lookup or indicator values in the result."
            }
        }
    }

    fn input(self) -> Option<Input> {
        match self {
            Self::Catalog => None,
            Self::Headers => Some(Input {
                key: "headers",
                bytes: MAX_HEADER_BYTES,
                description: "Complete UTF-8 header block ending in a blank line or AuditGlass header projection JSON; at most 64 KiB. No body, credentials or sensitive values.",
            }),
            Self::Browser => Some(Input {
                key: "inventory",
                bytes: MAX_BROWSER_BYTES,
                description: "Aggregate browser inventory JSON as text; at most 16 KiB. No raw profile, URLs, credentials or personal data.",
            }),
            Self::Advisories => Some(Input {
                key: "inventory",
                bytes: MAX_ADVISORY_BYTES,
                description: "Local component/advisory inventory JSON as text; at most 256 KiB. Do not include private identifiers or credentials.",
            }),
            Self::SqlSource => Some(Input {
                key: "source",
                bytes: MAX_SOURCE_BYTES,
                description: "Explicitly supplied, redacted Python source text; at most 256 KiB. Not a filename or command.",
            }),
            Self::JsSource
            | Self::TsSource
            | Self::TsxSource
            | Self::JavaSource
            | Self::PhpSource => Some(Input {
                key: "source",
                bytes: MAX_SOURCE_BYTES,
                description: "Explicitly supplied redacted source text in the language named by the tool; at most 256 KiB. Not a path, command or target.",
            }),
            Self::Indicators => Some(Input {
                key: "indicators",
                bytes: MAX_INDICATOR_BYTES,
                description: "Explicitly selected indicator lines; at most 64 KiB. Never include secrets or arbitrary logs.",
            }),
        }
    }

    fn definition(self) -> Value {
        let input_schema =
            match self.input() {
                None => json!({"type":"object","additionalProperties":false}),
                Some(input) => {
                    let mut properties = Map::new();
                    properties.insert(input.key.into(), json!({
                    "type":"string", "maxLength":input.bytes, "description":input.description
                }));
                    json!({
                        "type":"object", "properties":properties,
                        "required":[input.key], "additionalProperties":false
                    })
                }
            };
        json!({
            "name": self.name(),
            "description": self.description(),
            "inputSchema": input_schema,
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        })
    }

    fn invoke(self, text: Option<&str>) -> Result<Value, &'static str> {
        if let Some(input) = self.input() {
            let text = text.ok_or("missing evidence text")?;
            crate::scope::validate_artifact(text.as_bytes(), input.bytes)?;
        }
        let text = text.unwrap_or_default();
        match self {
            Self::Catalog => to_value(&json!({"schema":1,"rules":crate::catalog::RULES})),
            Self::Headers => findings(crate::headers::analyze(text)?),
            Self::Browser => findings(crate::browser::analyze(text)?),
            Self::Advisories => findings(crate::advisory::analyze(text)?),
            Self::SqlSource => to_value(&crate::sql_review::review(text)?),
            Self::JsSource => to_value(&crate::source_review::review(
                crate::source_review::Language::JavaScript,
                text,
            )?),
            Self::TsSource => to_value(&crate::source_review::review(
                crate::source_review::Language::TypeScript,
                text,
            )?),
            Self::TsxSource => to_value(&crate::source_review::review(
                crate::source_review::Language::Tsx,
                text,
            )?),
            Self::JavaSource => to_value(&crate::source_review::review(
                crate::source_review::Language::Java,
                text,
            )?),
            Self::PhpSource => to_value(&crate::source_review::review(
                crate::source_review::Language::Php,
                text,
            )?),
            Self::Indicators => {
                // Syntactic normalization only; DO NOT serialize the normalized
                // values because even a valid-looking token may contain secrets.
                let normalized = crate::intel::normalize(text);
                let mut counts = [0usize; 3];
                for marker in &normalized {
                    if marker.starts_with("ip:") {
                        counts[0] += 1;
                    } else if marker.starts_with("domain:") {
                        counts[1] += 1;
                    } else if marker.starts_with("sha256:") {
                        counts[2] += 1;
                    }
                }
                Ok(json!({
                    "schema":1,
                    "unique":counts.iter().sum::<usize>(),
                    "ip":counts[0],
                    "domain":counts[1],
                    "sha256":counts[2],
                    "limitation":"Only recognized syntactic forms were counted. No reputation, authenticity or completeness claim is made."
                }))
            }
        }
    }
}

fn to_value(value: &impl Serialize) -> Result<Value, &'static str> {
    serde_json::to_value(value).map_err(|_| "unable to serialize analysis result")
}

fn findings(result: Vec<crate::Finding>) -> Result<Value, &'static str> {
    #[derive(Serialize)]
    struct Observations {
        schema: u32,
        findings: Vec<crate::Finding>,
    }
    to_value(&Observations {
        schema: 1,
        findings: result,
    })
}

fn result(id: Value, value: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":value})
}

fn error(id: Value, code: i32, message: &'static str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn invalid_params(id: Value) -> Value {
    error(id, -32602, "Invalid params")
}

fn tool_failure(message: &'static str) -> Value {
    json!({"content":[{"type":"text","text":message}],"isError":true})
}

fn tool_success(data: Value) -> Value {
    let Ok(text) = serde_json::to_string(&data) else {
        return tool_failure("unable to serialize analysis result");
    };
    if text.len() > MAX_RESULT_BYTES {
        return tool_failure(
            "analysis result exceeds the MCP output budget; review a smaller artifact",
        );
    }
    json!({
        "content":[{"type":"text","text":text}],
        "structuredContent":data,
        "isError":false
    })
}

fn valid_id(id: &Value) -> bool {
    match id {
        Value::String(s) => s.len() <= MAX_ID_BYTES && !s.chars().any(char::is_control),
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

fn valid_meta(params: &Map<String, Value>) -> bool {
    params.get("_meta").is_none_or(Value::is_object)
}

fn only(params: &Map<String, Value>, fields: &[&str]) -> bool {
    valid_meta(params)
        && params
            .keys()
            .all(|key| key == "_meta" || fields.contains(&key.as_str()))
}

fn initialize(id: Value, params: &Map<String, Value>) -> Value {
    let Some(requested) = params.get("protocolVersion").and_then(Value::as_str) else {
        return invalid_params(id);
    };
    if requested.is_empty()
        || !valid_meta(params)
        || !params.get("capabilities").is_some_and(Value::is_object)
        || !params
            .get("clientInfo")
            .and_then(Value::as_object)
            .is_some_and(|info| {
                info.get("name").is_some_and(Value::is_string)
                    && info.get("version").is_some_and(Value::is_string)
            })
    {
        return invalid_params(id);
    }
    // A client that cannot speak the counteroffered version must disconnect.
    // No HTTP transport/session, resources, prompts, sampling or tasks.
    let protocol = match requested {
        OLDER_PROTOCOL_VERSION => OLDER_PROTOCOL_VERSION,
        _ => PROTOCOL_VERSION,
    };
    result(
        id,
        json!({
            "protocolVersion":protocol,
            "capabilities":{"tools":{"listChanged":false}},
            "serverInfo":{"name":"auditglass","version":env!("CARGO_PKG_VERSION")},
            "instructions":"Offline read-only evidence review. Supply only authorized, redacted evidence text; never paths, credentials, personal data or targets. Omitted findings are not certification of security."
        }),
    )
}

fn call(id: Value, params: &Map<String, Value>) -> Value {
    if !only(params, &["name", "arguments"]) {
        return invalid_params(id);
    }
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return invalid_params(id);
    };
    let Some(tool) = TOOLS.into_iter().find(|candidate| candidate.name() == name) else {
        return error(id, -32602, "Unknown tool");
    };
    let empty = Map::new();
    let args = match params.get("arguments") {
        Some(Value::Object(args)) => args,
        None => &empty,
        _ => return invalid_params(id),
    };
    let text = match tool.input() {
        None if args.is_empty() => None,
        Some(input) if args.len() == 1 => {
            let Some(text) = args.get(input.key).and_then(Value::as_str) else {
                return invalid_params(id);
            };
            Some(text)
        }
        _ => return invalid_params(id),
    };
    result(
        id,
        match tool.invoke(text) {
            Ok(data) => tool_success(data),
            Err(message) => tool_failure(message),
        },
    )
}

/// Handle one parsed MCP request without transport or global/session state.
/// The caller controls framing and lifecycle. Valid notifications never
/// return a response and do not dispatch tools. A valid JSON-RPC correlation
/// ID is echoed per protocol; do not use evidence or secrets as request IDs.
pub fn handle(request: Value) -> Option<Value> {
    let Some(message) = request.as_object() else {
        return Some(error(Value::Null, -32600, "Invalid request"));
    };
    let raw_id = message.get("id");
    let id = raw_id
        .filter(|id| valid_id(id))
        .cloned()
        .unwrap_or(Value::Null);
    if message.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || raw_id.is_some_and(|id| !valid_id(id))
    {
        return Some(error(id, -32600, "Invalid request"));
    }
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        // This server never issues requests of its own. Do not create a
        // response loop for incoming JSON-RPC response-shaped messages.
        if !message.contains_key("method")
            && raw_id.is_some()
            && (message.contains_key("result") ^ message.contains_key("error"))
        {
            return None;
        }
        return Some(error(id, -32600, "Invalid request"));
    };
    if method.len() > MAX_METHOD_BYTES
        || message.contains_key("result")
        || message.contains_key("error")
    {
        return Some(error(id, -32600, "Invalid request"));
    }
    // Includes notifications/initialized. In particular, even a notification
    // named tools/call cannot run a tool without a request/response ID.
    raw_id?;
    let empty = Map::new();
    let params = match message.get("params") {
        Some(Value::Object(params)) => params,
        None => &empty,
        _ => return Some(invalid_params(id)),
    };
    Some(match method {
        "initialize" => initialize(id, params),
        "ping" if only(params, &[]) => result(id, json!({})),
        "tools/list" if only(params, &[]) => result(
            id,
            json!({"tools":TOOLS.into_iter().map(Tool::definition).collect::<Vec<_>>()}),
        ),
        "tools/call" => call(id, params),
        "ping" | "tools/list" => invalid_params(id),
        _ => error(id, -32601, "Method not found"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpc(method: &str, params: Value) -> Value {
        handle(json!({"jsonrpc":"2.0","id":12,"method":method,"params":params})).unwrap()
    }

    fn tool(name: &str, arguments: Value) -> Value {
        rpc("tools/call", json!({"name":name,"arguments":arguments}))
    }

    fn check_success(response: &Value) -> &Value {
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], 12);
        let result = &response["result"];
        assert_eq!(result["isError"], false);
        assert!(result["structuredContent"].is_object());
        assert_eq!(result["content"][0]["type"], "text");
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(text).unwrap(),
            result["structuredContent"]
        );
        &result["structuredContent"]
    }

    #[test]
    fn handshake_offers_only_supported_legacy_versions() {
        for version in [
            PROTOCOL_VERSION,
            OLDER_PROTOCOL_VERSION,
            "2026-07-28",
            "CANARY_SECRET",
        ] {
            let response = rpc(
                "initialize",
                json!({
                    "protocolVersion":version,
                    "capabilities":{"ignored":{"secret":"CANARY_SECRET"}},
                    "clientInfo":{"name":"CANARY_SECRET","version":"0"}
                }),
            );
            assert_eq!(response["id"], 12);
            assert_eq!(
                response["result"]["protocolVersion"],
                if version == OLDER_PROTOCOL_VERSION {
                    OLDER_PROTOCOL_VERSION
                } else {
                    PROTOCOL_VERSION
                }
            );
            assert_eq!(
                response["result"]["capabilities"],
                json!({"tools":{"listChanged":false}})
            );
            assert_eq!(response["result"]["serverInfo"]["name"], "auditglass");
            assert!(!response.to_string().contains("CANARY_SECRET"));
        }
        assert_eq!(
            rpc("initialize", json!({"protocolVersion":PROTOCOL_VERSION}))["error"]["code"],
            -32602
        );
        assert_eq!(rpc("ping", json!({}))["result"], json!({}));
        assert_eq!(
            rpc("ping", json!({"_meta":{"progressToken":1}}))["result"],
            json!({})
        );
        assert!(handle(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).is_none());
        assert!(
            handle(json!({
                "jsonrpc":"2.0","method":"tools/call",
                "params":{"name":"catalog"}
            }))
            .is_none()
        );
    }

    #[test]
    fn static_catalog_and_tool_schema_match_dispatch() {
        let listing = rpc("tools/list", json!({}));
        let list = listing["result"]["tools"].as_array().unwrap();
        assert_eq!(list.len(), TOOLS.len());
        for (schema, tool) in list.iter().zip(TOOLS) {
            assert_eq!(schema["name"], tool.name());
            assert_eq!(schema["inputSchema"]["type"], "object");
            assert_eq!(schema["inputSchema"]["additionalProperties"], false);
            assert_eq!(schema["annotations"]["readOnlyHint"], true);
            assert_eq!(schema["annotations"]["openWorldHint"], false);
        }
        assert_eq!(
            list.iter()
                .map(|schema| schema["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "catalog",
                "analyze_headers",
                "analyze_browser",
                "analyze_advisories",
                "review_python_sql",
                "review_javascript_sql",
                "review_typescript_sql",
                "review_tsx_sql",
                "review_java_sql",
                "review_php_sql",
                "summarize_indicators"
            ]
        );
        let catalog = tool("catalog", json!({}));
        let payload = check_success(&catalog);
        assert_eq!(payload["schema"], 1);
        assert_eq!(
            payload["rules"].as_array().unwrap().len(),
            crate::catalog::RULES.len()
        );
    }

    #[test]
    fn source_tools_use_explicit_language_and_do_not_copy_source() {
        for (name, language, code) in [
            (
                "review_javascript_sql",
                "javascript",
                "db.query('SYNTHETIC_SOURCE_MARKER');",
            ),
            (
                "review_typescript_sql",
                "typescript",
                "const value: string = db.query('SYNTHETIC_SOURCE_MARKER');",
            ),
            (
                "review_tsx_sql",
                "tsx",
                "const value = <div>{db.query('SYNTHETIC_SOURCE_MARKER')}</div>;",
            ),
            (
                "review_java_sql",
                "java",
                "class Fixture { void check() { db.executeQuery(\"SYNTHETIC_SOURCE_MARKER\"); } }",
            ),
            (
                "review_php_sql",
                "php",
                "<?php $db->query('SYNTHETIC_SOURCE_MARKER');",
            ),
        ] {
            let response = tool(name, json!({"source":code}));
            let result = check_success(&response);
            assert_eq!(result["language"], language);
            assert_eq!(result["parse_complete"], true);
            assert_eq!(result["inspected_calls"], 1);
            assert!(!response.to_string().contains("SYNTHETIC_SOURCE_MARKER"));
        }
    }

    #[test]
    fn malformed_envelopes_and_calls_are_static_errors() {
        for invalid in [
            json!([]),
            json!(null),
            json!({"method":"CANARY_SECRET"}),
            json!({"jsonrpc":"2.0","id":null,"method":"ping"}),
            json!({"jsonrpc":"2.0","id":1.5,"method":"ping"}),
        ] {
            let response = handle(invalid).unwrap();
            assert_eq!(response["error"]["code"], -32600);
            assert!(!response.to_string().contains("CANARY_SECRET"));
        }
        let unknown_method = rpc("CANARY_SECRET", json!({}));
        assert_eq!(unknown_method["error"]["code"], -32601);
        let invalid_tool = tool("CANARY_SECRET", json!({}));
        assert_eq!(invalid_tool["error"]["code"], -32602);
        let invalid_arguments = [
            tool("analyze_headers", json!({"path":"CANARY_SECRET"})),
            tool(
                "analyze_headers",
                json!({"headers":"x: y\n\n","url":"CANARY_SECRET"}),
            ),
            tool("catalog", json!({"command":"CANARY_SECRET"})),
            tool("analyze_headers", json!({"headers":123})),
            rpc(
                "tools/call",
                json!({"name":"catalog","task":{"secret":"CANARY_SECRET"}}),
            ),
            rpc("tools/list", json!({"cursor":"CANARY_SECRET"})),
            rpc("ping", json!({"_meta":"CANARY_SECRET"})),
        ];
        for response in invalid_arguments {
            assert_eq!(response["error"]["code"], -32602);
            assert_eq!(response["id"], 12);
            assert!(!response.to_string().contains("CANARY_SECRET"));
        }
        assert!(!unknown_method.to_string().contains("CANARY_SECRET"));
        assert!(!invalid_tool.to_string().contains("CANARY_SECRET"));
        // Correlation ID is the only caller string copied to the RPC envelope.
        let response = handle(json!({"jsonrpc":"2.0","id":"opaque-123","method":"ping"})).unwrap();
        assert_eq!(response["id"], "opaque-123");
    }

    #[test]
    fn evidence_tools_reuse_pure_analyzers_without_leaking_inputs() {
        let headers = "HTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: CANARY_SECRET=SECRET_VALUE\nUnknown: SECRET_VALUE\n\n";
        let header_result = tool("analyze_headers", json!({"headers":headers}));
        assert_eq!(
            check_success(&header_result)["findings"],
            serde_json::to_value(crate::headers::analyze(headers).unwrap()).unwrap()
        );
        assert!(!header_result.to_string().contains("CANARY_SECRET"));
        assert!(!header_result.to_string().contains("SECRET_VALUE"));

        let browser = tool(
            "analyze_browser",
            json!({"inventory":r#"{"secure_context":true,"mixed_content_count":2,"third_party_script_count":0,"insecure_form_count":0,"password_form_count":0,"uses_third_party_cookies":null}"#}),
        );
        assert_eq!(check_success(&browser)["schema"], 1);
        assert!(browser.to_string().contains("browser.mixed-content"));

        let advisory = tool(
            "analyze_advisories",
            json!({"inventory":r#"{"components":[{"name":"CANARY_SECRET","version":"1"}],"advisories":[{"id":"CVE-2026-1234","name":"CANARY_SECRET","version":"1","severity":"high"}]}"#}),
        );
        assert_eq!(check_success(&advisory)["schema"], 1);
        assert!(!advisory.to_string().contains("CANARY_SECRET"));
        assert!(!advisory.to_string().contains("CVE-2026-1234"));

        let sql = tool(
            "review_python_sql",
            json!({"source":"db.execute(query, (CANARY_SECRET,))\n"}),
        );
        assert_eq!(check_success(&sql)["parse_complete"], true);
        assert!(!sql.to_string().contains("CANARY_SECRET"));

        let indicators = tool(
            "summarize_indicators",
            json!({
                "indicators":format!("EXAMPLE.test\nexample.test\n192.0.2.1\n{}\n", "a".repeat(64))
            }),
        );
        let summary = check_success(&indicators);
        assert_eq!(summary["unique"], 3);
        assert_eq!(summary["ip"], 1);
        assert_eq!(summary["domain"], 1);
        assert_eq!(summary["sha256"], 1);
        assert!(!indicators.to_string().contains("example.test"));
        assert!(!indicators.to_string().contains("192.0.2.1"));
        assert!(!indicators.to_string().contains(&"a".repeat(64)));
    }

    #[test]
    fn bad_or_oversized_evidence_is_an_explicit_tool_error() {
        for response in [
            tool("analyze_headers", json!({"headers":"Broken CANARY_SECRET"})),
            tool(
                "analyze_headers",
                json!({"headers":"a".repeat(MAX_HEADER_BYTES+1)}),
            ),
            tool("analyze_browser", json!({"inventory":"CANARY_SECRET"})),
            tool("analyze_advisories", json!({"inventory":"CANARY_SECRET"})),
            tool(
                "review_python_sql",
                json!({"source": "a".repeat(MAX_SOURCE_BYTES+1)}),
            ),
            tool(
                "summarize_indicators",
                json!({"indicators":"CANARY_SECRET\0"}),
            ),
        ] {
            assert_eq!(response["id"], 12);
            assert_eq!(response["result"]["isError"], true);
            assert!(response["result"].get("structuredContent").is_none());
            assert!(!response.to_string().contains("CANARY_SECRET"));
        }
        let big = tool_success(json!({"result":"a".repeat(MAX_RESULT_BYTES+1)}));
        assert_eq!(big["isError"], true);
        assert!(big.get("structuredContent").is_none());
    }
}
