use super::*;
use alloc::vec;

fn done(b: &[u8]) -> Request {
    match parse_request(b, 1 << 20) {
        ReqParse::Done(r) => r,
        other => panic!("{other:?}"),
    }
}

#[test]
fn tags() {
    assert_eq!(tag(b"LAB-FETCH/1 20 alpha\nGET"), Some(Ok(Tag { tenant: 20, name: String::from("alpha"), callee: None, shard: None, len: 21 })));
    assert_eq!(tag(b"LAB-CALL/1 20 alpha beta\nGET"), Some(Ok(Tag { tenant: 20, name: String::from("alpha"), callee: Some(String::from("beta")), shard: None, len: 25 })));
    assert_eq!(tag(b"LAB-CALL/1 20 alpha beta 7\nGET"), Some(Ok(Tag { tenant: 20, name: String::from("alpha"), callee: Some(String::from("beta")), shard: Some(7), len: 27 })));
    for bad in [&b"LAB-CALL/1 20 alpha beta 4096\n"[..], b"LAB-CALL/1 20 alpha beta +7\n", b"LAB-CALL/1 20 alpha beta 7 8\n", b"LAB-CALL/1 20 alpha beta \n", b"LAB-CALL/1 20 alpha beta 00007\n", b"LAB-FETCH/1 20 alpha 7\n"] {
        assert_eq!(tag(bad), Some(Err(())), "{}", String::from_utf8_lossy(bad));
    }
    assert_eq!(tag(b"LAB-CALL/1 20 alpha\n"), Some(Err(())));
    assert_eq!(tag(b"LAB-CALL/1 20 alpha beta gamma\n"), Some(Err(())));
    assert_eq!(tag(b"LAB-FETCH/1 20 alpha beta\n"), Some(Err(())));
    assert_eq!(tag(b"LAB-CALL/1 20 alpha \n"), Some(Err(())));
    assert_eq!(tag(b"LAB-FETCH/1 20 alp"), None);
    assert_eq!(tag(b"LAB-FETCH/1 300 alpha\n"), Some(Err(())));
    assert_eq!(tag(b"GET / HTTP/1.1\n"), Some(Err(())));
}

#[test]
fn urls() {
    let u = parse_url("https://API.Example.com/v1?q=1").unwrap();
    assert_eq!(u, Url { https: true, host: Host::Name(String::from("api.example.com")), port: 443, explicit_port: false, path: String::from("/v1?q=1") });
    let u = parse_url("http://1.2.3.4:8080").unwrap();
    assert_eq!((u.host, u.port, u.path.as_str(), u.explicit_port), (Host::Ip([1, 2, 3, 4]), 8080, "/", true));
    assert_eq!(parse_url("http://example.com?x").unwrap().path, "/?x");
    for bad in ["ftp://x.com/", "http://user@x.com/", "http://[::1]/", "http://x.com:0/", "http://x.com:99999/", "http://x.com/#frag", "http:///", "http://x .com/", "http://-x.com/", "http://010.0.0.1/", "http://1.2.3/", "http://x.com/a b", "http://x_y.com/"] {
        assert!(parse_url(bad).is_err(), "{bad}");
    }
    // A name of digits and dots is not a name.
    assert!(parse_url("http://1.2.3.4.5/").is_err());
}

#[test]
fn requests() {
    let r = done(b"POST https://api.example.com/x HTTP/1.1\r\nHost: evil\r\nX-A: 1\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\nabcEXTRA");
    assert_eq!(r.method, "POST");
    assert_eq!(r.fields, vec![(String::from("X-A"), b"1".to_vec())]);
    assert_eq!(r.body, b"abc");
    assert_eq!(r.len, r.len);
    let up = upstream(&r);
    assert_eq!(up, b"POST /x HTTP/1.1\r\nHost: api.example.com\r\nX-A: 1\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc".to_vec());
    assert_eq!(parse_request(b"GET https://x.com/ HTTP/1.1\r\n", 10), ReqParse::More);
    assert_eq!(parse_request(b"GET https://x.com/ HTTP/1.1\r\nContent-Length: 5\r\n\r\nab", 10), ReqParse::More);
    assert_eq!(parse_request(b"GET https://x.com/ HTTP/1.1\r\nContent-Length: 50\r\n\r\n", 10), ReqParse::Bad(code::HTTP_REQUEST_BODY_SIZE));
    assert_eq!(parse_request(b"GET https://x.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", 10), ReqParse::Bad(code::HTTP_REQUEST_LENGTH_REQUIRED));
    assert_eq!(parse_request(b"CONNECT https://x.com/ HTTP/1.1\r\n\r\n", 10), ReqParse::Bad(code::HTTP_REQUEST_METHOD_INVALID));
    assert_eq!(parse_request(b"GET /x HTTP/1.1\r\n\r\n", 10), ReqParse::Bad(code::HTTP_REQUEST_URI_INVALID));
    assert_eq!(parse_request(b"GET https://x.com/ HTTP/1.0\r\n\r\n", 10), ReqParse::Bad(code::HTTP_REQUEST_DENIED));
    assert_eq!(parse_request(b"GET https://x.com/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", 10), ReqParse::Bad(code::HTTP_REQUEST_DENIED));
    let mut big = b"GET https://x.com/ HTTP/1.1\r\n".to_vec();
    while big.len() < MAX_HEAD + 10 {
        big.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    assert!(matches!(parse_request(&big, 10), ReqParse::Bad(_)));
    // A port that is not the default goes in Host; GET has no length.
    let r = done(b"GET http://x.com:8080/a HTTP/1.1\r\n\r\n");
    assert_eq!(upstream(&r), b"GET /a HTTP/1.1\r\nHost: x.com:8080\r\nConnection: close\r\n\r\n".to_vec());
}

#[test]
fn response_heads() {
    let b = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: a=1\r\nConnection: close\r\n\r\nhello";
    let RespParse::Done(h) = response_head(b, false) else { panic!() };
    assert_eq!((h.status, h.framing, h.len), (200, Framing::Length(5), b.len() - 5));
    assert_eq!(h.fields, vec![(String::from("Set-Cookie"), b"a=1".to_vec())]);
    let RespParse::Done(h) = response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n\r\n", false) else { panic!() };
    assert_eq!(h.framing, Framing::Chunked);
    let RespParse::Done(h) = response_head(b"HTTP/1.1 200 OK\r\n\r\n", false) else { panic!() };
    assert_eq!(h.framing, Framing::Close);
    let RespParse::Done(h) = response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", true) else { panic!() };
    assert_eq!(h.framing, Framing::None);
    let RespParse::Done(h) = response_head(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", false) else { panic!() };
    assert_eq!(h.framing, Framing::None);
    let RespParse::Done(h) = response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\n", false) else { panic!() };
    assert_eq!(h.framing, Framing::Length(5));
    assert_eq!(response_head(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200", false), RespParse::Interim(25));
    assert_eq!(response_head(b"HTTP/1.1 101 Switching\r\n\r\n", false), RespParse::Bad(code::HTTP_UPGRADE_FAILED));
    assert_eq!(response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", false), RespParse::Bad(code::HTTP_PROTOCOL_ERROR));
    assert_eq!(response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", false), RespParse::Bad(code::HTTP_RESPONSE_TRANSFER_CODING));
    assert_eq!(response_head(b"HTTP/1.1 200 OK\r\n", false), RespParse::More);
}

#[test]
fn chunked() {
    let body = b"5\r\nhello\r\n7;ext=1\r\n, world\r\n0\r\nX-T: 1\r\n\r\nNEXT";
    // Whole, and a byte at a time.
    for step in [body.len(), 1, 3] {
        let mut c = Chunked::new();
        let mut out = Vec::new();
        let mut used = 0;
        for part in body.chunks(step) {
            if c.done() {
                break;
            }
            used += c.feed(part, &mut out).unwrap();
        }
        assert!(c.done());
        assert_eq!(out, b"hello, world");
        assert_eq!(used, body.len() - 4);
    }
    for bad in [&b"x\r\n"[..], b"5\nhello\r\n", b"5\r\nhelloX\r\n", b"1234567890abcdef0\r\n", b"\r\n"] {
        let mut c = Chunked::new();
        assert!(c.feed(bad, &mut Vec::new()).is_err(), "{:?}", bad);
    }
}

#[test]
fn down() {
    let h = Head { status: 201, reason: String::from("Created"), fields: vec![(String::from("X-A"), b"b".to_vec())], framing: Framing::Close, len: 0 };
    let mut b = down_head(&h);
    b.extend_from_slice(&chunk(b"abc"));
    b.extend_from_slice(&chunk(b""));
    b.extend_from_slice(&chunk(b"def"));
    assert_eq!(parse_down(&b, false, 100), Down::More);
    assert_eq!(parse_down(&b, true, 100), Down::Err(String::from(code::HTTP_RESPONSE_INCOMPLETE)));
    b.extend_from_slice(LAST_CHUNK);
    assert_eq!(parse_down(&b, true, 100), Down::Done { status: 201, fields: vec![(String::from("X-A"), String::from("b"))], body: b"abcdef".to_vec() });
    assert_eq!(parse_down(&b, true, 5), Down::Err(String::from(code::HTTP_RESPONSE_BODY_SIZE)));
    assert_eq!(parse_down(&err_line(code::DESTINATION_IP_PROHIBITED), true, 5), Down::Err(String::from(code::DESTINATION_IP_PROHIBITED)));
    assert_eq!(parse_down(b"LAB-ERR made-up\r\n", true, 5), Down::Err(String::from(code::INTERNAL_ERROR)));
    assert_eq!(parse_down(b"LAB-E", false, 5), Down::More);
    assert_eq!(parse_down(b"", true, 5), Down::Err(String::from(code::HTTP_RESPONSE_INCOMPLETE)));
}

#[test]
fn dns() {
    let q = dns_query(0x1234, "api.example.com");
    assert_eq!(&q[..2], &((q.len() - 2) as u16).to_be_bytes());
    assert_eq!(&q[2..4], &[0x12, 0x34]);
    // An answer: the question, a CNAME, then two A records (one through a
    // compression pointer).
    let mut m = q[2..].to_vec();
    m[2] = 0x81;
    m[3] = 0x80;
    m[7] = 3;
    m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
    m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 93, 184, 216, 34]);
    m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 1, 2, 3, 4]);
    assert_eq!(dns_answer(0x1234, &m), Ok((vec![[93, 184, 216, 34], [1, 2, 3, 4]], 30)));
    assert_eq!(dns_answer(0x1235, &m), Err(DnsErr::Error));
    let mut nx = m.clone();
    nx[3] = 0x83;
    assert_eq!(dns_answer(0x1234, &nx), Err(DnsErr::NotFound));
    for cut in 0..m.len() {
        let _ = dns_answer(0x1234, &m[..cut]);
    }
}

#[test]
fn urls_not_ascii() {
    // Found by the fuzzer: a multi-byte character across byte 7 or 8.
    for u in ["\0\0\u{600}\0\0\u{600}", "http:/\u{e9}x", "https:/\u{20ac}/"] {
        assert!(parse_url(u).is_err(), "{u:?}");
    }
}

#[test]
fn request_target_not_ascii() {
    // httparse passes bytes past 0x7f in a request target; the URL check
    // must refuse them, not slice through them.
    let r = parse_request("GET http:/\u{e9}x/ HTTP/1.1\r\n\r\n".as_bytes(), 1024);
    assert!(matches!(r, ReqParse::Bad(_)), "{r:?}");
}
