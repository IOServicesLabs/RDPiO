//! Secret-safe diagnostic capture for Windows 365 / AVD RDP Shortpath
//! (`--shortpath-capture <path>` or `RDPIO_SHORTPATH_CAPTURE=<path>`).
//!
//! Writes one JSON object per line (JSONL) recording every stage of a W365
//! Shortpath negotiation so the remaining Basix DCT / rendezvous layers can be
//! engineered against real gateway responses without leaking credentials:
//! - Sanitized ARM `/api/arm/v2/connections` response + `protocolConfigResponseAsJson`
//! - Local `rdpnanoTransport.dll` discovery & ICE/STUN/TURN `Allocate` results
//! - Sanitized rendezvous REST broker response & WebSocket connect outcome
//! - Full rendezvous signaling frames (classified as TLS record / JSON / binary,
//!   with JSON secret keys redacted and URL query tokens stripped)
//! - `Initiate Multitransport Request` PDUs (`request_id`, protocol flags, outcome)

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use serde_json::{json, Map, Value};

struct Sink {
    file: File,
    started: Instant,
}

static SINK: OnceLock<Mutex<Option<Sink>>> = OnceLock::new();

fn sink_cell() -> &'static Mutex<Option<Sink>> {
    SINK.get_or_init(|| {
        let initial = std::env::var_os("RDPIO_SHORTPATH_CAPTURE")
            .filter(|p| !p.is_empty())
            .and_then(|p| open_file(Path::new(&p)));
        Mutex::new(initial)
    })
}

fn open_file(path: &Path) -> Option<Sink> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    match OpenOptions::new().create(true).write(true).truncate(true).open(path) {
        Ok(file) => {
            tracing::info!(path = %path.display(), "W365 Shortpath capture enabled (secret-safe JSONL)");
            Some(Sink { file, started: Instant::now() })
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "could not open Shortpath capture file");
            None
        }
    }
}

/// Enable Shortpath JSONL capture to `path` (from `--shortpath-capture`).
pub fn enable(path: &str) {
    if path.is_empty() {
        return;
    }
    if let Some(sink) = open_file(Path::new(path)) {
        if let Ok(mut guard) = sink_cell().lock() {
            *guard = Some(sink);
        }
        record("meta", json!({
            "version": env!("CARGO_PKG_VERSION"),
            "build": option_env!("RDPIO_BUILD").unwrap_or("dev"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        }));
    }
}

/// Whether capture is currently active.
#[allow(dead_code)]
pub fn is_active() -> bool {
    sink_cell().lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Append one timestamped JSONL event if capture is active.
pub fn record(event: &str, data: Value) {
    let Ok(mut guard) = sink_cell().lock() else { return };
    let Some(sink) = guard.as_mut() else { return };
    let t_ms = sink.started.elapsed().as_millis() as u64;
    let line = json!({
        "t_ms": t_ms,
        "event": event,
        "data": data,
    });
    if let Ok(s) = serde_json::to_string(&line) {
        let _ = writeln!(sink.file, "{s}");
        let _ = sink.file.flush();
    }
}

/// Secret key substrings redacted from captured JSON objects (case-insensitive).
const SECRET_KEYS: &[&str] = &[
    "token",
    "password",
    "secret",
    "authblob",
    "authguid",
    "servercert",
    "cookie",
    "credential",
    "privatekey",
    "pwd",
    "sig",
];

/// Strip query-string parameter values (which carry `RDmiGatewayToken`, SAS
/// tokens, etc.) while keeping scheme, host, path, and query key names.
pub fn sanitize_url(raw: &str) -> String {
    let Some((base, query)) = raw.split_once('?') else {
        return raw.to_string();
    };
    let keys: Vec<String> = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let k = kv.split_once('=').map_or(kv, |(k, _)| k);
            format!("{k}=<redacted>")
        })
        .collect();
    format!("{base}?{}", keys.join("&"))
}

/// Deep-scrub a JSON value for safe diagnostic capture:
/// - Redacts secret keys (keeping byte length).
/// - Sanitizes URLs containing query strings.
/// - Expands embedded JSON strings (`protocolConfigResponseAsJson`) recursively
///   so their full schema is visible.
pub fn sanitize_json(v: &Value) -> Value {
    sanitize_value("", v)
}

fn sanitize_value(key: &str, v: &Value) -> Value {
    let lower = key.to_ascii_lowercase();
    if !lower.is_empty() && SECRET_KEYS.iter().any(|s| lower.contains(s)) {
        return match v {
            Value::Null => Value::Null,
            Value::String(s) => Value::String(format!("<redacted:{}B>", s.len())),
            _ => Value::String("<redacted>".into()),
        };
    }
    match v {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, val) in map {
                out.insert(k.clone(), sanitize_value(k, val));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|x| sanitize_value("", x)).collect()),
        Value::String(s) => {
            if s.starts_with("http://")
                || s.starts_with("https://")
                || s.starts_with("ws://")
                || s.starts_with("wss://")
            {
                Value::String(sanitize_url(s))
            } else if lower.contains("json") && s.trim_start().starts_with('{') {
                if let Ok(inner) = serde_json::from_str::<Value>(s) {
                    sanitize_value("", &inner)
                } else {
                    Value::String(s.clone())
                }
            } else if s.len() > 256 {
                Value::String(format!("<str:{}B>", s.len()))
            } else {
                Value::String(s.clone())
            }
        }
        other => other.clone(),
    }
}

/// Classify and format a raw signaling WebSocket frame for capture (secret-safe).
pub fn describe_frame(idx: usize, direction: &str, msg: &[u8]) -> Value {
    // TLS record header: content_type in 20..=23 (0x14..=0x17), legacy version 0x03 0x00..=0x04.
    if msg.len() >= 5 && (0x14..=0x17).contains(&msg[0]) && msg[1] == 0x03 && msg[2] <= 0x04 {
        let rec_len = u16::from_be_bytes([msg[3], msg[4]]);
        let hs_type = (msg[0] == 0x16 && msg.len() >= 6).then_some(msg[5]);
        let hex: String = msg.iter().take(256).map(|b| format!("{b:02x}")).collect();
        return json!({
            "idx": idx,
            "dir": direction,
            "len": msg.len(),
            "kind": "tls_record",
            "tls_content_type": msg[0],
            "tls_version": format!("{:02x}{:02x}", msg[1], msg[2]),
            "tls_record_len": rec_len,
            "tls_handshake_type": hs_type,
            "head_hex": hex,
        });
    }
    let trimmed = msg.strip_suffix(&[0]).unwrap_or(msg);
    if let Ok(v) = serde_json::from_slice::<Value>(trimmed) {
        return json!({
            "idx": idx,
            "dir": direction,
            "len": msg.len(),
            "kind": "json",
            "body": sanitize_json(&v),
        });
    }
    const MAX_HEX: usize = 1024;
    let slice = &msg[..msg.len().min(MAX_HEX)];
    let hex: String = slice.iter().map(|b| format!("{b:02x}")).collect();
    let ascii: String = slice
        .iter()
        .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
        .collect();
    json!({
        "idx": idx,
        "dir": direction,
        "len": msg.len(),
        "kind": "binary",
        "truncated": msg.len() > MAX_HEX,
        "head_hex": hex,
        "head_ascii": ascii,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_url_strips_tokens_but_keeps_path() {
        let u = "https://gw.wvd.microsoft.com/api/arm/v2/connections/rendezvousclient/abc?RDmiGatewayToken=secret123&foo=bar";
        assert_eq!(
            sanitize_url(u),
            "https://gw.wvd.microsoft.com/api/arm/v2/connections/rendezvousclient/abc?RDmiGatewayToken=<redacted>&foo=<redacted>"
        );
    }

    #[test]
    fn sanitize_json_redacts_secrets_and_expands_protocol_config() {
        let raw = json!({
            "redirectedAuthBlob": "supersecretblob",
            "gatewayLocation": "https://gw.example/ws?RDmiGatewayToken=abc",
            "iceServersConfig": {
                "turnEnabled": true,
                "turnServers": [{ "url": { "host": "turn.example", "port": 3478 }, "username": "u", "password": "pw" }]
            },
            "protocolConfigResponseAsJson": "{\"RendezvousMode\":4,\"SmilesVersion\":3}"
        });
        let clean = sanitize_json(&raw);
        let text = clean.to_string();
        assert!(!text.contains("supersecretblob"));
        assert!(!text.contains("abc"));
        assert!(!text.contains("\"pw\""));
        assert!(text.contains("\"RendezvousMode\":4"));
        assert!(text.contains("turn.example"));
    }

    #[test]
    fn describe_frame_detects_tls_json_and_binary() {
        let tls = [0x16u8, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00];
        let d = describe_frame(1, "in", &tls);
        assert_eq!(d["kind"], "tls_record");
        assert_eq!(d["tls_handshake_type"], 1);

        let js = br#"{"Version":1,"Username":"u1","Password":"secret","Candidates":[]}"#;
        let d = describe_frame(2, "in", js);
        assert_eq!(d["kind"], "json");
        assert!(!d.to_string().contains("secret"));
        assert_eq!(d["body"]["Version"], 1);
    }
}
