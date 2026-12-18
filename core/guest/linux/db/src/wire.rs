//! What a run and the db task say to each other over a `db_open` link,
//! after the core's tag line: one request, one answer, each a JSON body
//! in the shape of HTTP/1.1 (as an object call's), so a runtime's own
//! code for its outgoing requests reads the answer. The link ends with
//! the answer.
//!
//! ```text
//! request  POST / HTTP/1.1\r\ncontent-length: N\r\n\r\n
//!          {"batch": [{"sql": "INSERT INTO t VALUES (?, ?)", "params": [1, "x"]}, ...]}
//! answer   HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n
//!          {"results": [{"columns": [...], "rows": [[...]], "changes": 1, "last_row_id": 7}, ...]}
//!          (400) {"error": "statement 2: no such table: u", "kind": "sql"}
//!          (503) {"error": "...", "kind": "retry"}   (504) {"error": "...", "kind": "unknown"}
//! ```
//!
//! A value is `null`, a number (an integer when it is one), a string, or a
//! blob as `{"blob": "BASE64"}`; `true` and `false` are 1 and 0. `kind` says
//! what a failed batch left behind: `sql` (the batch's own error; nothing
//! of it kept), `retry` (certainly not applied: this node does not serve
//! the database now; try again, at the same address), `unknown` (it may or
//! may not have been applied: the store did not answer in time).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::{Map, Number, Value as J};

use crate::sql::{Out, Stmt, Value};

/// The most statements in one batch (D1's limit is 50 for a binding's
/// batch; more are refused rather than run).
pub const MAX_STATEMENTS: usize = 100;

#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    Results(Vec<Out>),
    Sql(String),
    Retry(String),
    Unknown(String),
}

/// The most bytes of a request's head.
pub const MAX_HEAD: usize = 4096;

/// A request's head, from the bytes read so far: `None`, not all of it
/// yet; else where its body starts and how long the body is, or why the
/// head is refused. Only `POST /` with a `content-length`.
pub fn request_head(b: &[u8]) -> Option<Result<(usize, usize), String>> {
    let Some(end) = b.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if b.len() > MAX_HEAD { Some(Err("the request's head is too long".into())) } else { None };
    };
    if end > MAX_HEAD {
        return Some(Err("the request's head is too long".into()));
    }
    let Ok(head) = core::str::from_utf8(&b[..end]) else { return Some(Err("the request's head is not text".into())) };
    let mut lines = head.split("\r\n");
    if lines.next() != Some("POST / HTTP/1.1") {
        return Some(Err("a request is POST / HTTP/1.1".into()));
    }
    let mut len = None;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { return Some(Err("a field without a colon".into())) };
        if k.eq_ignore_ascii_case("content-length") {
            match v.trim().parse::<usize>() {
                Ok(n) if len.is_none() => len = Some(n),
                _ => return Some(Err("a bad content-length".into())),
            }
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            return Some(Err("give a content-length, not a transfer-encoding".into()));
        }
    }
    Some(len.map(|n| (end + 4, n)).ok_or_else(|| "no content-length".into()))
}

/// An answer as the run reads it: its status, then the JSON in one chunk
/// (a runtime reads every service's answer as the egress task gives an
/// origin's: chunked).
pub fn http_answer(a: &Answer) -> Vec<u8> {
    let status = match a {
        Answer::Results(_) => "200 OK",
        Answer::Sql(_) => "400 Bad Request",
        Answer::Retry(_) => "503 Service Unavailable",
        Answer::Unknown(_) => "504 Gateway Timeout",
    };
    let body = encode_answer(a);
    let mut v = alloc::format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n", body.len()).into_bytes();
    v.extend_from_slice(&body);
    v.extend_from_slice(b"\r\n0\r\n\r\n");
    v
}

pub fn parse_request(b: &[u8]) -> Result<Vec<Stmt>, String> {
    let j: J = serde_json::from_slice(b).map_err(|e| e.to_string())?;
    let batch = j.get("batch").and_then(J::as_array).ok_or("no \"batch\" array")?;
    if batch.is_empty() || batch.len() > MAX_STATEMENTS {
        return Err("a batch holds 1 to 100 statements".into());
    }
    let mut out = Vec::with_capacity(batch.len());
    for (i, s) in batch.iter().enumerate() {
        let sql = s.get("sql").and_then(J::as_str).ok_or_else(|| alloc::format!("statement {}: no \"sql\"", i + 1))?;
        let mut params = Vec::new();
        if let Some(ps) = s.get("params") {
            for p in ps.as_array().ok_or_else(|| alloc::format!("statement {}: \"params\" is not an array", i + 1))? {
                params.push(value(p).ok_or_else(|| alloc::format!("statement {}: a parameter is not null, a number, a string, a boolean or {{\"blob\": BASE64}}", i + 1))?);
            }
        }
        out.push(Stmt { sql: sql.to_string(), params });
    }
    Ok(out)
}

fn value(p: &J) -> Option<Value> {
    Some(match p {
        J::Null => Value::Null,
        J::Bool(b) => Value::Int(*b as i64),
        J::Number(n) => match n.as_i64() {
            Some(i) => Value::Int(i),
            None => Value::Real(n.as_f64()?),
        },
        J::String(s) => Value::Text(s.clone()),
        J::Object(o) if o.len() == 1 => Value::Blob(b64_decode(o.get("blob")?.as_str()?)?),
        _ => return None,
    })
}

fn json(v: &Value) -> J {
    match v {
        Value::Null => J::Null,
        Value::Int(i) => J::Number((*i).into()),
        Value::Real(r) => Number::from_f64(*r).map_or(J::Null, J::Number),
        Value::Text(s) => J::String(s.clone()),
        Value::Blob(b) => {
            let mut m = Map::new();
            m.insert("blob".into(), J::String(b64_encode(b)));
            J::Object(m)
        }
    }
}

pub fn encode_answer(a: &Answer) -> Vec<u8> {
    let mut m = BTreeMap::new();
    match a {
        Answer::Results(outs) => {
            let rs: Vec<J> = outs
                .iter()
                .map(|o| {
                    let mut r = Map::new();
                    r.insert("columns".into(), J::Array(o.columns.iter().map(|c| J::String(c.clone())).collect()));
                    r.insert("rows".into(), J::Array(o.rows.iter().map(|row| J::Array(row.iter().map(json).collect())).collect()));
                    r.insert("changes".into(), J::Number(o.changes.into()));
                    r.insert("last_row_id".into(), J::Number(o.last_row_id.into()));
                    J::Object(r)
                })
                .collect();
            m.insert("results", J::Array(rs));
        }
        Answer::Sql(e) | Answer::Retry(e) | Answer::Unknown(e) => {
            let kind = match a {
                Answer::Sql(_) => "sql",
                Answer::Retry(_) => "retry",
                _ => "unknown",
            };
            m.insert("error", J::String(e.clone()));
            m.insert("kind", J::String(kind.into()));
        }
    }
    serde_json::to_vec(&m).unwrap_or_default()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..4 {
            if k <= c.len() {
                s.push(B64[(n >> (18 - 6 * k) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if s.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for (q, c) in s.chunks(4).enumerate() {
        let last = q == s.len() / 4 - 1;
        let pad = c.iter().rev().take_while(|&&x| x == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (k, &x) in c.iter().enumerate() {
            let v = if k >= 4 - pad { 0 } else { B64.iter().position(|&y| y == x)? as u32 };
            n = n << 6 | v;
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    Some(out)
}
