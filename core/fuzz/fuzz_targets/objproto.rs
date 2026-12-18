//! The bytes of an object call (`guest/linux/objproto`): between a run and
//! the objects task, and the store's listing read back. Against what
//! ASSURANCE.md claims of them, from calls and listings built here from the
//! input, and on any bytes:
//!
//! * any bytes: every parser answers (no panic) and a call takes no more
//!   than it was given;
//! * a key is taken exactly when a plain reference written here takes it
//!   (UTF-8, 1 to 1024 bytes, no control character or `\`, no empty, `.`
//!   or `..` part but a trailing slash); a call written as the runtimes
//!   write it, with any key, reads back as the same call if the key is
//!   taken and is refused 400 if not; every strict prefix of a whole call
//!   waits for more;
//! * whatever call is taken, its key beneath a tenant's prefix stays
//!   beneath it once resolved as a path (`.` and `..` parts, empty parts
//!   merged): resolving changes nothing;
//! * an answer (`answer`) reads back through the runtimes' parser
//!   (`fetchproto::parse_down`) as the same status, fields (any CR, LF or
//!   other byte a field may not hold taken out) and body; cut short it is
//!   never whole;
//! * a listing built here, with keys of the tenant and of others, reads back
//!   as exactly the tenant's own keys and prefixes, its prefix taken off;
//!   and a cut-short one's cursor sorts after every name it gave.
#![no_main]

use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use objproto::*;

/// The reference: is `k` a key?
fn is_key(k: &str) -> bool {
    if k.is_empty() || k.len() > 1024 {
        return false;
    }
    for c in k.chars() {
        let n = c as u32;
        if n < 0x20 || (0x7f..0xa0).contains(&n) || c == '\\' {
            return false;
        }
    }
    let parts: Vec<&str> = k.split('/').collect();
    for (i, p) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        if *p == "." || *p == ".." || (p.is_empty() && !last) {
            return false;
        }
    }
    true
}

/// A path resolved as a resolver does: empty and `.` parts dropped, `..`
/// takes one off (never above the root).
fn resolve(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            x => out.push(x),
        }
    }
    out.join("/")
}

fn key(i: &mut Input) -> String {
    const PIECES: [&str; 16] = ["a", "b", "/", ".", "..", "%", "?", "#", " ", "\\", "\n", "\u{7f}", "\u{85}", "é", "€", "+"];
    let mut s = String::new();
    for _ in 0..i.below(12) {
        s.push_str(PIECES[i.below(PIECES.len())]);
    }
    if i.below(16) == 0 {
        s.push_str(&"k".repeat(1000 + i.below(40)));
    }
    s
}

fn text(i: &mut Input) -> String {
    const PIECES: [&str; 8] = ["a", "b", "/", "&", "<", ">", "\"", "é"];
    (0..1 + i.below(6)).map(|_| PIECES[i.below(PIECES.len())]).collect()
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    match i.below(5) {
        0 => {
            // Any bytes.
            let b = i.rest();
            let _ = tag(b);
            if let Parse::Done(c, n) = parse_call(b, 1 << 16) {
                assert!(n <= b.len());
                if let Call::Get { key } | Call::Head { key } | Call::Delete { key } | Call::Put { key, .. } = &c {
                    assert!(is_key(key), "{key:?} taken");
                }
            }
            let s = String::from_utf8_lossy(b);
            let _ = parse_listing(&s, "fn/5/");
            let _ = xml_text(&s);
            let _ = pct_decode(&s);
        }
        1 => {
            // A call as the runtimes write it, with any key.
            let k = key(&mut i);
            let ok = is_key(&k);
            assert_eq!(key_ok(&k), ok, "{k:?}");
            let c = match i.below(4) {
                0 => Call::Get { key: k.clone() },
                1 => Call::Head { key: k.clone() },
                2 => Call::Delete { key: k.clone() },
                _ => {
                    let cond = match i.below(3) {
                        0 => Cond::Any,
                        1 => Cond::Absent,
                        _ => Cond::Match(format!("\"{}\"", i.below(1000))),
                    };
                    let ct = if i.bool() { Some(String::from("text/plain; charset=utf-8")) } else { None };
                    Call::Put { key: k.clone(), body: i.some(200).to_vec(), content_type: ct, cond }
                }
            };
            let b = call_bytes(&c);
            if k.is_empty() {
                // `GET /` is a listing; no other call names no key.
                let want = if matches!(c, Call::Get { .. }) { Parse::Done(Call::List { prefix: String::new(), after: None, limit: MAX_LIST, delimiter: false }, b.len()) } else { Parse::Bad(400, "") };
                match (parse_call(&b, 1 << 16), want) {
                    (Parse::Done(x, n), Parse::Done(y, m)) => assert_eq!((x, n), (y, m)),
                    (Parse::Bad(400, _), Parse::Bad(..)) => {}
                    (got, _) => panic!("no key: {got:?}"),
                }
                return;
            }
            match parse_call(&b, 1 << 16) {
                Parse::Done(got, n) => {
                    assert!(ok, "{k:?} is not a key, and was taken");
                    assert_eq!(got, c);
                    assert_eq!(n, b.len());
                    // Beneath a tenant's prefix, it stays there resolved.
                    let full = format!("fn/5/{k}");
                    assert_eq!(resolve(&full), full.trim_end_matches('/'), "{k:?} resolves elsewhere");
                    for n in 0..b.len() {
                        assert!(matches!(parse_call(&b[..n], 1 << 16), Parse::More | Parse::Bad(..)), "a prefix of {n} bytes was whole");
                    }
                    for n in 0..b.len().min(b.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(0)) {
                        assert_eq!(parse_call(&b[..n], 1 << 16), Parse::More, "a head cut at {n} refused");
                    }
                }
                Parse::Bad(400, _) => assert!(!ok, "{k:?} is a key, and was refused"),
                other => panic!("{k:?}: {other:?}"),
            }
        }
        2 => {
            // A listing's words.
            let prefix = text(&mut i);
            let after = if i.bool() { Some(text(&mut i)) } else { None };
            let c = Call::List { prefix, after, limit: 1 + i.below(1000) as u32, delimiter: i.bool() };
            let b = call_bytes(&c);
            assert_eq!(parse_call(&b, 0), Parse::Done(c, b.len()));
        }
        3 => {
            // An answer, as a runtime reads it.
            let status = [200u16, 204, 404, 412, 413, 503][i.below(6)];
            let v1 = String::from_utf8_lossy(i.some(20)).into_owned();
            let v2 = String::from_utf8_lossy(i.some(20)).into_owned();
            let body = i.some(300).to_vec();
            let a = answer(status, &[("etag", &v1), ("content-type", &v2)], &body);
            match fetchproto::parse_down(&a, true, 1 << 20) {
                fetchproto::Down::Done { status: s, fields, body: b } => {
                    assert_eq!((s, &b), (status, &body));
                    let clean = |v: &str| v.chars().filter(|c| (' '..='~').contains(c)).collect::<String>().trim().to_string();
                    assert_eq!(fields, vec![(String::from("etag"), clean(&v1)), (String::from("content-type"), clean(&v2))]);
                }
                d => panic!("{d:?}"),
            }
            let cut = i.below(a.len());
            assert!(!matches!(fetchproto::parse_down(&a[..cut], true, 1 << 20), fetchproto::Down::Done { .. }), "cut at {cut} and whole");
        }
        _ => {
            // A listing from the store: the tenant's keys and others'.
            let mine = "fn/5/";
            let others = ["fn/6/", "fn/55/", "fn/", "", "fn/5"];
            let mut x = String::from("<ListBucketResult><Name>b</Name>");
            let truncated = i.bool();
            x.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
            let mut want = Vec::new();
            let mut want_p = Vec::new();
            for _ in 0..i.below(8) {
                let k = text(&mut i);
                let own = i.bool();
                let full = if own { format!("{mine}{k}") } else { format!("{}{k}", others[i.below(others.len())]) };
                let n = i.below(1 << 20) as u64;
                if i.below(4) == 0 {
                    x.push_str(&format!("<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>", xml_esc(&full)));
                    if let Some(p) = full.strip_prefix(mine).filter(|p| !p.is_empty()) {
                        want_p.push(p.to_string());
                    }
                } else {
                    x.push_str(&format!("<Contents><Key>{}</Key><Size>{n}</Size><ETag>&quot;e&quot;</ETag><LastModified>t</LastModified></Contents>", xml_esc(&full)));
                    if let Some(k) = full.strip_prefix(mine).filter(|k| !k.is_empty()) {
                        want.push((k.to_string(), n));
                    }
                }
            }
            x.push_str("</ListBucketResult>");
            let l = parse_listing(&x, mine).expect("a listing");
            let got: Vec<(String, u64)> = l.objects.iter().map(|o| (o.key.clone(), o.size)).collect();
            assert_eq!(got, want);
            assert_eq!(l.prefixes, want_p);
            if let Some(c) = &l.cursor {
                assert!(l.truncated);
                for k in got.iter().map(|(k, _)| k).chain(l.prefixes.iter()) {
                    assert!(c.as_bytes() >= k.as_bytes(), "cursor {c:?} before {k:?}");
                }
                // The greatest name given; past it, when it is a rolled-up
                // prefix, every name beginning with it.
                let top_key = got.iter().map(|(k, _)| k.as_str()).max();
                let top_pre = l.prefixes.iter().map(|p| p.as_str()).max();
                match (top_key, top_pre) {
                    (Some(k), Some(p)) if k > p => assert_eq!(c, k),
                    (_, Some(p)) => assert!(c.as_bytes() > format!("{p}{}", "\u{10FFFE}".repeat(3)).as_bytes(), "cursor {c:?} inside prefix {p:?}"),
                    (Some(k), None) => assert_eq!(c, k),
                    (None, None) => panic!("a cursor with no names"),
                }
            }
            let _ = list_json(&l);
        }
    }
});
