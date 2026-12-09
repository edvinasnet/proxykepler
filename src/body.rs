//! Body decoding and formatting: content-encoding, JSON pretty print, hex dump, cURL, HAR.

use crate::store::{Flow, Kind, header};
use std::io::Read;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BodyKind {
    Empty,
    Json,
    Text,
    Image,
    Binary,
}

/// Decoded bodies larger than this are refused (decompression bombs).
pub const DECODE_LIMIT: u64 = 64 * 1024 * 1024;

/// Reads `r` to the end, failing once more than [`DECODE_LIMIT`] bytes come out.
fn read_limited(r: impl Read, what: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    r.take(DECODE_LIMIT + 1).read_to_end(&mut out).map_err(|e| format!("{what}: {e}"))?;
    if out.len() as u64 > DECODE_LIMIT {
        return Err(format!("{what}: decoded body is larger than {} MB — showing raw bytes", DECODE_LIMIT >> 20));
    }
    Ok(out)
}

/// Undo Content-Encoding (gzip, deflate, br). Returns the input on unknown encodings.
pub fn decode(headers: &[(String, String)], body: &[u8]) -> Result<Vec<u8>, String> {
    let enc = header(headers, "content-encoding").unwrap_or("").to_ascii_lowercase();
    let mut data = body.to_vec();
    // Applied in order, so undo in reverse.
    for e in enc.split(',').map(str::trim).filter(|e| !e.is_empty()).rev() {
        data = match e {
            "gzip" | "x-gzip" => read_limited(flate2::read::MultiGzDecoder::new(&data[..]), "gzip")?,
            "deflate" => match read_limited(flate2::read::ZlibDecoder::new(&data[..]), "deflate") {
                Ok(out) => out,
                Err(e) if e.contains("larger than") => return Err(e),
                Err(_) => read_limited(flate2::read::DeflateDecoder::new(&data[..]), "deflate")?,
            },
            "br" => read_limited(brotli::Decompressor::new(&data[..], 4096), "brotli")?,
            "identity" => data,
            other => return Err(format!("unsupported content-encoding \"{other}\" — showing raw bytes")),
        };
    }
    Ok(data)
}

pub fn classify(headers: &[(String, String)], body: &[u8]) -> BodyKind {
    if body.is_empty() {
        return BodyKind::Empty;
    }
    let ct = header(headers, "content-type").unwrap_or("").to_ascii_lowercase();
    if ct.starts_with("image/") && !ct.contains("svg") {
        return BodyKind::Image;
    }
    if ct.contains("json") || ((body[0] == b'{' || body[0] == b'[') && serde_json::from_slice::<serde_json::Value>(body).is_ok()) {
        return BodyKind::Json;
    }
    if std::str::from_utf8(body).is_ok() || ct.starts_with("text/") || ct.contains("xml") || ct.contains("javascript") {
        return BodyKind::Text;
    }
    BodyKind::Binary
}

pub fn pretty_json(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    serde_json::to_string_pretty(&v).ok()
}

pub fn hex_dump(data: &[u8], limit: usize) -> String {
    let mut s = String::new();
    for (i, chunk) in data[..data.len().min(limit)].chunks(16).enumerate() {
        s.push_str(&format!("{:08x}  ", i * 16));
        for j in 0..16 {
            match chunk.get(j) {
                Some(b) => s.push_str(&format!("{b:02x} ")),
                None => s.push_str("   "),
            }
            if j == 7 {
                s.push(' ');
            }
        }
        s.push(' ');
        for &b in chunk {
            s.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
        }
        s.push('\n');
    }
    if data.len() > limit {
        s.push_str(&format!("… {} more bytes\n", data.len() - limit));
    }
    s
}

/// Query string pairs, percent-decoded.
pub fn query_pairs(path: &str) -> Vec<(String, String)> {
    let Some((_, q)) = path.split_once('?') else { return Vec::new() };
    form_pairs(q)
}

pub fn form_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn cookies(f: &Flow) -> (Vec<(String, String)>, Vec<String>) {
    let req = f
        .req_headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|c| {
            let c = c.trim();
            (!c.is_empty()).then(|| {
                let (k, v) = c.split_once('=').unwrap_or((c, ""));
                (k.to_owned(), v.to_owned())
            })
        })
        .collect();
    let resp = f.resp_headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")).map(|(_, v)| v.clone()).collect();
    (req, resp)
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn curl(f: &Flow) -> String {
    let mut parts = vec!["curl".to_string()];
    if f.method != "GET" {
        parts.push(format!("-X {}", sh_quote(&f.method)));
    }
    parts.push(sh_quote(&f.url()));
    for (k, v) in &f.req_headers {
        let lk = k.to_ascii_lowercase();
        if lk == "content-length" || lk == "proxy-connection" || lk == "connection" {
            continue;
        }
        parts.push(format!("-H {}", sh_quote(&format!("{k}: {v}"))));
        if lk == "accept-encoding" {
            parts.push("--compressed".into());
        }
    }
    if !f.req_body.is_empty() {
        match std::str::from_utf8(&f.req_body) {
            Ok(s) => parts.push(format!("--data-binary {}", sh_quote(s))),
            Err(_) => parts.push("--data-binary @body.bin".into()),
        }
    }
    parts.join(" \\\n  ")
}

/// Raw HTTP/1.1-style text of the request.
pub fn raw_request(f: &Flow) -> String {
    let mut s = format!("{} {} {}\n", f.method, f.path, f.http_version);
    if f.req_header("host").is_none() && f.kind != Kind::Tunnel {
        s.push_str(&format!("Host: {}\n", f.authority()));
    }
    for (k, v) in &f.req_headers {
        s.push_str(&format!("{k}: {v}\n"));
    }
    s.push('\n');
    s.push_str(&String::from_utf8_lossy(&f.req_body));
    s
}

pub fn raw_response(f: &Flow) -> String {
    let Some(status) = f.status else { return String::new() };
    let mut s = format!("{} {} {}\n", f.resp_version, status, reason(status));
    for (k, v) in &f.resp_headers {
        s.push_str(&format!("{k}: {v}\n"));
    }
    s.push('\n');
    let body = decode(&f.resp_headers, &f.resp_body).unwrap_or_else(|_| f.resp_body.to_vec());
    match std::str::from_utf8(&body) {
        Ok(t) => s.push_str(t),
        Err(_) => s.push_str(&format!("<{} bytes of binary data>", body.len())),
    }
    s
}

pub fn reason(status: u16) -> &'static str {
    hyper::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("")
}

/// HTTP Archive (HAR 1.2) of the given flows.
pub fn har(flows: &[&Flow]) -> String {
    use serde_json::json;
    let entries: Vec<_> = flows
        .iter()
        .filter(|f| f.kind != Kind::Tunnel)
        .map(|f| {
            let hdrs = |h: &[(String, String)]| h.iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>();
            let body = decode(&f.resp_headers, &f.resp_body).unwrap_or_else(|_| f.resp_body.to_vec());
            let (text, encoding) = match std::str::from_utf8(&body) {
                Ok(t) => (t.to_owned(), None),
                Err(_) => (base64(&body), Some("base64")),
            };
            let mut content = json!({"size": body.len(), "mimeType": f.resp_header("content-type").unwrap_or(""), "text": text});
            if let Some(e) = encoding {
                content["encoding"] = json!(e);
            }
            let mut req = json!({
                "method": f.method, "url": f.url(), "httpVersion": f.http_version,
                "headers": hdrs(&f.req_headers), "cookies": [],
                "queryString": query_pairs(&f.path).iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>(),
                "headersSize": -1, "bodySize": f.req_body.len(),
            });
            if !f.req_body.is_empty() {
                req["postData"] = json!({
                    "mimeType": f.req_header("content-type").unwrap_or(""),
                    "text": String::from_utf8_lossy(&f.req_body),
                });
            }
            json!({
                "startedDateTime": f.started.to_rfc3339(),
                "time": f.duration_ms.unwrap_or(0.0),
                "request": req,
                "response": {
                    "status": f.status.unwrap_or(0), "statusText": f.status.map(reason).unwrap_or(""),
                    "httpVersion": f.resp_version, "headers": hdrs(&f.resp_headers), "cookies": [],
                    "content": content, "redirectURL": f.resp_header("location").unwrap_or(""),
                    "headersSize": -1, "bodySize": f.resp_size,
                },
                "cache": {},
                "timings": {"send": 0, "wait": f.ttfb_ms.unwrap_or(0.0), "receive": (f.duration_ms.unwrap_or(0.0) - f.ttfb_ms.unwrap_or(0.0)).max(0.0)},
                "serverIPAddress": "",
            })
        })
        .collect();
    let har = json!({"log": {"version": "1.2", "creator": {"name": "proxykepler", "version": env!("CARGO_PKG_VERSION")}, "entries": entries}});
    serde_json::to_string_pretty(&har).unwrap_or_default()
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompression_bomb_is_refused() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let zeros = vec![0u8; 1 << 20];
        for _ in 0..(DECODE_LIMIT >> 20) + 1 {
            gz.write_all(&zeros).unwrap();
        }
        let bomb = gz.finish().unwrap();
        let h = vec![("Content-Encoding".to_string(), "gzip".to_string())];
        let err = decode(&h, &bomb).unwrap_err();
        assert!(err.contains("larger than"), "{err}");
    }

    #[test]
    fn curl_quotes_the_method() {
        let mut f = Flow::new(Kind::Http, "GET`touch /tmp/x`", "http", "a.com", 80, "/");
        f.req_headers = vec![];
        assert!(curl(&f).contains("-X 'GET`touch /tmp/x`'"));
    }
    use std::io::Write;

    #[test]
    fn gzip_roundtrip() {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"hello world").unwrap();
        let gz = e.finish().unwrap();
        let h = vec![("Content-Encoding".to_string(), "gzip".to_string())];
        assert_eq!(decode(&h, &gz).unwrap(), b"hello world");
    }

    #[test]
    fn percent() {
        assert_eq!(percent_decode("a%20b+c%2"), "a b c%2");
        assert_eq!(query_pairs("/x?a=1&b=%C3%A4"), vec![("a".into(), "1".into()), ("b".into(), "ä".into())]);
    }

    #[test]
    fn b64() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn curl_quotes() {
        let mut f = Flow::new(Kind::Http, "POST", "https", "a.com", 443, "/x");
        f.req_body = bytes::Bytes::from_static(b"it's");
        assert!(curl(&f).contains("'it'\\''s'"));
    }
}
