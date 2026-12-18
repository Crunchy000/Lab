//! `cargo test` on the host: each rule of the call, the answer as a runtime
//! reads it, and the store's listing read back.

extern crate std;

use super::*;
use alloc::string::ToString;
use alloc::vec;

fn done(b: &[u8]) -> Call {
    match parse_call(b, 1 << 20) {
        Parse::Done(c, n) => {
            assert_eq!(n, b.len(), "the whole call taken");
            c
        }
        other => panic!("{:?}: {other:?}", String::from_utf8_lossy(b)),
    }
}

fn bad(b: &[u8]) -> u16 {
    match parse_call(b, 1 << 20) {
        Parse::Bad(s, _) => s,
        other => panic!("{:?} was taken: {other:?}", String::from_utf8_lossy(b)),
    }
}

#[test]
fn the_tag() {
    assert_eq!(tag(b"LAB-OBJ/1 7 alpha\nGET"), Some(Ok((7, "alpha".to_string(), 18))));
    assert_eq!(tag(b"LAB-OBJ/1 0 a\n"), Some(Ok((0, "a".to_string(), 14))));
    assert_eq!(tag(b"LAB-OBJ/1 7 alp"), None, "no newline yet");
    for b in [&b"LAB-FETCH/1 7 a\n"[..], b"LAB-OBJ/1 256 a\n", b"LAB-OBJ/1 07 a\n", b"LAB-OBJ/1 +7 a\n", b"LAB-OBJ/1 7\n", b"LAB-OBJ/1 7 \n", b"LAB-OBJ/1 7 a b\n", b"LAB-OBJ/1 x a\n"] {
        assert_eq!(tag(b), Some(Err(())), "{:?}", String::from_utf8_lossy(b));
    }
    let long = [b"LAB-OBJ/1 1 ".to_vec(), vec![b'a'; 100]].concat();
    assert_eq!(tag(&long), Some(Err(())), "no newline within a tag's length");
}

#[test]
fn keys() {
    for k in ["a", "a/b", "dir/", "a.b", "..a", "a..", "a/.b/c", "ünïcode/ключ", "a b", "x?y#z%", &"k".repeat(MAX_KEY)] {
        assert!(key_ok(k), "{k:?} is a key");
    }
    for k in ["", "/a", "a//b", ".", "..", "a/.", "a/..", "../a", "a/../b", "a/./b", "a\\b", "a\nb", "a\0b", "a\x7fb", "a\u{85}b", &"k".repeat(MAX_KEY + 1)] {
        assert!(!key_ok(k), "{k:?} is not a key");
    }
}

#[test]
fn percent() {
    assert_eq!(pct_decode("a%2Fb%20c"), Some("a/b c".to_string()));
    assert_eq!(pct_decode("%e2%82%ac"), Some("€".to_string()));
    assert_eq!(pct_decode("a+b"), Some("a+b".to_string()));
    for s in ["%", "%2", "%zz", "%ff"] {
        assert_eq!(pct_decode(s), None, "{s}");
    }
    let k = "a b/€?#%+&=.._~";
    assert_eq!(pct_decode(&pct_encode(k)).as_deref(), Some(k));
}

#[test]
fn calls() {
    assert_eq!(done(b"GET /a/b HTTP/1.1\r\n\r\n"), Call::Get { key: "a/b".into() });
    assert_eq!(done(b"HEAD /a%20b HTTP/1.1\r\nx-other: 1\r\n\r\n"), Call::Head { key: "a b".into() });
    assert_eq!(done(b"DELETE /a HTTP/1.1\r\n\r\n"), Call::Delete { key: "a".into() });
    assert_eq!(
        done(b"PUT /k HTTP/1.1\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello"),
        Call::Put { key: "k".into(), body: b"hello".to_vec(), content_type: Some("text/plain".into()), cond: Cond::Any }
    );
    assert_eq!(done(b"PUT /k HTTP/1.1\r\nif-match: \"abc\"\r\n\r\n"), Call::Put { key: "k".into(), body: vec![], content_type: None, cond: Cond::Match("\"abc\"".into()) });
    assert_eq!(done(b"PUT /k HTTP/1.1\r\nif-none-match: *\r\ncontent-length: 1\r\n\r\nx"), Call::Put { key: "k".into(), body: b"x".to_vec(), content_type: None, cond: Cond::Absent });
    assert_eq!(done(b"GET / HTTP/1.1\r\n\r\n"), Call::List { prefix: "".into(), after: None, limit: MAX_LIST, delimiter: false });
    assert_eq!(
        done(b"GET /?prefix=a%2Fb&after=a%2Fb%2Fc&limit=10&delimiter=%2F HTTP/1.1\r\n\r\n"),
        Call::List { prefix: "a/b".into(), after: Some("a/b/c".into()), limit: 10, delimiter: true }
    );
    assert_eq!(done(b"GET /?after= HTTP/1.1\r\n\r\n"), Call::List { prefix: "".into(), after: None, limit: MAX_LIST, delimiter: false });
}

#[test]
fn refusals() {
    // Keys that would leave the tenant's prefix, or are not keys at all.
    for t in ["/..", "/a/../../b", "/a/%2E%2E/b", "/%2E", "/a//b", "//a", "/a%5Cb", "/a%00", "/a%0Ab", "/%ff", "/a?b", "/a#b"] {
        assert_eq!(bad(format!("GET {t} HTTP/1.1\r\n\r\n").as_bytes()), 400, "{t}");
    }
    assert_eq!(bad(format!("GET /{} HTTP/1.1\r\n\r\n", "k".repeat(MAX_KEY + 1)).as_bytes()), 400);
    // Methods, versions and the shape of a call.
    assert_eq!(bad(b"POST /a HTTP/1.1\r\n\r\n"), 400);
    assert_eq!(bad(b"GET /a HTTP/1.0\r\n\r\n"), 400);
    assert_eq!(bad(b"GET a HTTP/1.1\r\n\r\n"), 400);
    assert_eq!(bad(b"GET http://x/a HTTP/1.1\r\n\r\n"), 400);
    assert_eq!(bad(b"PUT / HTTP/1.1\r\n\r\n"), 400, "a listing is a GET");
    assert_eq!(bad(b"DELETE /?prefix=a HTTP/1.1\r\n\r\n"), 400);
    // Fields.
    assert_eq!(bad(b"GET /a HTTP/1.1\r\ncontent-length: 1\r\n\r\nx"), 400, "a GET with a body");
    assert_eq!(bad(b"GET /a HTTP/1.1\r\nif-match: x\r\n\r\n"), 400, "a GET with a condition");
    assert_eq!(bad(b"PUT /a HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n"), 400);
    assert_eq!(bad(b"PUT /a HTTP/1.1\r\ncontent-length: 1\r\ncontent-length: 2\r\n\r\nxy"), 400);
    assert_eq!(bad(b"PUT /a HTTP/1.1\r\ncontent-length: -1\r\n\r\n"), 400);
    assert_eq!(bad(b"PUT /a HTTP/1.1\r\ncontent-length: 1234567890123\r\n\r\n"), 400);
    assert_eq!(bad(b"PUT /a HTTP/1.1\r\nif-none-match: \"x\"\r\n\r\n"), 400);
    assert_eq!(bad(b"PUT /a HTTP/1.1\r\nif-match: \"x\"\r\nif-none-match: *\r\n\r\n"), 400);
    assert_eq!(bad(b"PUT /a HTTP/1.1\r\ncontent-type: a\r\ncontent-type: b\r\n\r\n"), 400);
    assert_eq!(bad("PUT /a HTTP/1.1\r\ncontent-type: tëxt\r\n\r\n".as_bytes()), 400);
    // Listings.
    for q in ["limit=0", "limit=1001", "limit=x", "limit=+5", "delimiter=-", "prefix=a&prefix=b", "other=1", "prefix=%0A", "after=%5C", "prefix=%ff"] {
        assert_eq!(bad(format!("GET /?{q} HTTP/1.1\r\n\r\n").as_bytes()), 400, "{q}");
    }
    // Sizes.
    assert_eq!(parse_call(b"PUT /a HTTP/1.1\r\ncontent-length: 11\r\n\r\n", 10), Parse::Bad(413, "the object is larger than the objects task takes (max_mib=)"));
    let long = format!("GET /a HTTP/1.1\r\nx: {}\r\n", "y".repeat(MAX_HEAD));
    assert_eq!(bad(long.as_bytes()), 400, "a head over its limit, even before its end");
}

#[test]
fn more_until_whole() {
    let c = b"PUT /k HTTP/1.1\r\ncontent-length: 5\r\n\r\nhello";
    for n in 0..c.len() {
        assert_eq!(parse_call(&c[..n], 100), Parse::More, "{n} bytes");
    }
    // Bytes after the call are not its.
    let mut more = c.to_vec();
    more.extend_from_slice(b"GET /x HTTP/1.1\r\n\r\n");
    assert!(matches!(parse_call(&more, 100), Parse::Done(_, n) if n == c.len()));
}

#[test]
fn round_trip() {
    let calls = [
        Call::Get { key: "a b/€".into() },
        Call::Head { key: "x?y#z&%".into() },
        Call::Delete { key: "dir/".into() },
        Call::Put { key: "k".into(), body: b"\0\r\n\xff".to_vec(), content_type: Some("application/octet-stream".into()), cond: Cond::Match("\"e\"".into()) },
        Call::Put { key: "k".into(), body: vec![], content_type: None, cond: Cond::Absent },
        Call::List { prefix: "a/b c".into(), after: Some("a/b c/d&e=f".into()), limit: 7, delimiter: true },
        Call::List { prefix: "".into(), after: None, limit: 1000, delimiter: false },
    ];
    for c in calls {
        assert_eq!(done(&call_bytes(&c)), c);
    }
}

#[test]
fn answers_read_as_a_runtime_reads_them() {
    let a = answer(200, &[("etag", "\"abc\""), ("size", "3"), ("content-type", "text/plain\r\nx-evil: 1")], b"abc");
    match fetchproto::parse_down(&a, true, 1 << 20) {
        fetchproto::Down::Done { status, fields, body } => {
            assert_eq!(status, 200);
            assert_eq!(body, b"abc");
            assert_eq!(fields.len(), 3, "{fields:?}: no field smuggled in");
            assert!(fields.iter().any(|(k, v)| k == "content-type" && v == "text/plainx-evil: 1"));
        }
        d => panic!("{d:?}"),
    }
    let r = refusal(404, "no such object");
    assert!(matches!(fetchproto::parse_down(&r, true, 100), fetchproto::Down::Done { status: 404, ref body, .. } if body == b"no such object"));
    let e = answer(204, &[], b"");
    assert!(matches!(fetchproto::parse_down(&e, true, 100), fetchproto::Down::Done { status: 204, ref body, .. } if body.is_empty()));
    // Cut short: the runtime sees it was not whole.
    assert!(matches!(fetchproto::parse_down(&a[..a.len() - 3], true, 100), fetchproto::Down::Err(_)));
}

const MINE: &str = "fn/5/";

fn xml(contents: &[(&str, u64)], prefixes: &[&str], truncated: bool) -> String {
    let mut x = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>b</Name><Prefix>fn/5/</Prefix>");
    x.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
    for (k, n) in contents {
        x.push_str(&format!("<Contents><Key>{k}</Key><LastModified>2026-12-17T10:00:00.000Z</LastModified><ETag>&quot;e{n}&quot;</ETag><Size>{n}</Size><StorageClass>STANDARD</StorageClass></Contents>"));
    }
    for p in prefixes {
        x.push_str(&format!("<CommonPrefixes><Prefix>{p}</Prefix></CommonPrefixes>"));
    }
    x.push_str("</ListBucketResult>");
    x
}

#[test]
fn listings() {
    let x = xml(&[("fn/5/a", 1), ("fn/5/b&amp;c", 2), ("fn/6/theirs", 3), ("fn/55/also-theirs", 4), ("fn/5/", 0)], &["fn/5/d/", "fn/6/e/"], false);
    let l = parse_listing(&x, MINE).unwrap();
    let keys: Vec<&str> = l.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, ["a", "b&c"], "only the tenant's own keys, its prefix taken off");
    assert_eq!(l.objects[1].size, 2);
    assert_eq!(l.objects[1].etag, "\"e2\"");
    assert_eq!(l.objects[0].uploaded, "2026-12-17T10:00:00.000Z");
    assert_eq!(l.prefixes, ["d/"]);
    assert!(!l.truncated && l.cursor.is_none());
    assert_eq!(list_json(&l), "{\"objects\":[{\"key\":\"a\",\"size\":1,\"etag\":\"\\\"e1\\\"\",\"uploaded\":\"2026-12-17T10:00:00.000Z\"},{\"key\":\"b&c\",\"size\":2,\"etag\":\"\\\"e2\\\"\",\"uploaded\":\"2026-12-17T10:00:00.000Z\"}],\"prefixes\":[\"d/\"],\"truncated\":false}");

    // Cut short: the cursor is the last name, or past a last prefix.
    let l = parse_listing(&xml(&[("fn/5/a", 1), ("fn/5/z", 1)], &["fn/5/m/"], true), MINE).unwrap();
    assert_eq!(l.cursor.as_deref(), Some("z"));
    let l = parse_listing(&xml(&[("fn/5/a", 1)], &["fn/5/m/"], true), MINE).unwrap();
    assert_eq!(l.cursor.as_deref(), Some("m/\u{10FFFF}"));
    assert!(l.cursor.as_ref().unwrap().as_bytes() > "m/zzz".as_bytes());
    assert!(l.cursor.as_ref().unwrap().as_bytes() < "n".as_bytes());
    let l = parse_listing(&xml(&[], &[], true), MINE).unwrap();
    assert!(!l.truncated && l.cursor.is_none(), "nothing to go on from");

    assert_eq!(parse_listing("<Error><Code>AccessDenied</Code></Error>", MINE), Err(()));
    assert_eq!(parse_listing(&xml(&[("fn/5/a", 1)], &[], false).replace("<Size>1</Size>", "<Size>x</Size>"), MINE), Err(()));
    assert_eq!(parse_listing(&xml(&[("fn/5/a&bogus;", 1)], &[], false), MINE), Err(()));
}

#[test]
fn xml_escapes() {
    assert_eq!(xml_text("a&amp;b&lt;&gt;&quot;&apos;&#65;&#x42;").as_deref(), Some("a&b<>\"'AB"));
    for s in ["&", "&amp", "&nope;", "&#xD800;", "&#99999999;", "&#;"] {
        assert_eq!(xml_text(s), None, "{s}");
    }
}

#[test]
fn json_strings() {
    assert_eq!(json_str("a\"b\\c\nd\u{1}\u{2028}é"), "\"a\\\"b\\\\c\\u000ad\\u0001\\u2028é\"");
}
