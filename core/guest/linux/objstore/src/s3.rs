//! The S3 API on the store (path-style requests): buckets, objects with
//! ranges and conditions, versioning (enabled, suspended, delete markers),
//! listing (v1, v2, versions, uploads, parts), multipart uploads, copy,
//! batch delete. Every request is signed (SigV4) unless the server runs
//! without keys.

use crate::auth::{self, AwsChunked, Keys};
use crate::cluster::Cluster;
use crate::http::{Begin, Body, Done, Piece, Req, Resp, Sink};
use crate::store::{self, hex, Body as SBody, BucketRec, ChunkRef, Store, Version, CHUNK, INLINE};
use crate::xml::{self, esc, iso, HEAD, NS};
use md5::{Digest as _, Md5};
use sha2::Sha256;
use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

pub struct S3 {
    pub store: Store,
    /// The other two nodes, if this is one of three.
    pub cluster: Option<Cluster>,
    pub keys: Option<Keys>,
    pub region: String,
    pub requests: u64,
    last_gc: Instant,
}

pub fn err(status: u16, code: &str, msg: &str) -> Resp {
    Resp::xml(status, format!("{HEAD}<Error><Code>{code}</Code><Message>{}</Message></Error>", esc(msg)))
}

/// A put under a fenced prefix with an older writer's epoch. The body names
/// the store's epoch (`epoch=N`), which a new writer reads with a probe
/// at epoch 0 before it raises the fence.
pub fn fenced_out(epoch: u64) -> Resp {
    err(409, "FencedOut", &format!("a newer writer holds this prefix: epoch={epoch}"))
}

/// `x-objstore-fence: <prefix>=<epoch>`, the prefix a prefix of `key`.
fn fence_header(req: &Req, key: &str) -> Result<Option<(String, u64)>, Resp> {
    let Some(h) = req.header("x-objstore-fence") else { return Ok(None) };
    let bad = || err(400, "InvalidArgument", "x-objstore-fence is <prefix>=<epoch>, the prefix a prefix of the key");
    let (pre, e) = h.trim().rsplit_once('=').ok_or_else(bad)?;
    let e: u64 = e.parse().map_err(|_| bad())?;
    if !key.starts_with(pre) {
        return Err(bad());
    }
    Ok(Some((pre.to_string(), e)))
}

fn store_err(e: store::Err) -> Resp {
    match e {
        store::Err::Full => err(507, "InsufficientStorage", "the region is full"),
        e => err(500, "InternalError", &e.to_string()),
    }
}

fn quote(etag: &str) -> String {
    format!("\"{etag}\"")
}

fn vid_str(v: &Version) -> String {
    if v.null {
        "null".into()
    } else {
        format!("{:016x}", v.vid)
    }
}

/// S3's url encoding for `encoding-type=url` listings.
fn kenc(s: &str, url: bool) -> String {
    if url {
        auth::enc(s, true)
    } else {
        s.to_string()
    }
}

fn valid_bucket(n: &str) -> bool {
    (3..=63).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && n.as_bytes()[0].is_ascii_alphanumeric()
        && n.as_bytes()[n.len() - 1].is_ascii_alphanumeric()
}

impl S3 {
    pub fn new(store: Store, keys: Option<Keys>, region: String) -> S3 {
        S3 { store, cluster: None, keys, region, requests: 0, last_gc: Instant::now() }
    }

    /// In a cluster, before a read: copy from a peer what it has of this
    /// key or prefix and this node lacks (with `bucket` empty, the
    /// buckets). With no peer to ask, 503: this node alone may be stale.
    fn quorum(&mut self, bucket: &str, prefix: &str, exact: bool) -> Result<(), Resp> {
        let Some(c) = self.cluster.as_mut() else { return Ok(()) };
        c.pull(&mut self.store, bucket, prefix, exact).map_err(|e| {
            eprintln!("objstore: read from a peer: {e}");
            err(503, "ServiceUnavailable", "no other node answered; try again")
        })
    }

    /// Nothing to do for a second: compact a little.
    pub fn idle(&mut self) {
        if self.last_gc.elapsed().as_secs() >= 5 {
            self.last_gc = Instant::now();
            if let Err(e) = self.store.gc(50, 1) {
                eprintln!("objstore: gc: {e}");
            }
        }
    }

    pub fn read_piece(&self, p: &Piece) -> Result<Vec<u8>, store::Err> {
        match p {
            Piece::Chunk { c, off, len } => {
                let b = self.store.read_chunk(c)?;
                Ok(b[*off as usize..(*off + *len) as usize].to_vec())
            }
            Piece::Inline { bucket, key, vid, off, len } => {
                let v = self
                    .store
                    .objects
                    .get(&(bucket.clone(), key.clone()))
                    .and_then(|vs| vs.iter().find(|v| v.vid == *vid))
                    .ok_or_else(|| store::Err::Corrupt("the version went away".into()))?;
                let b = self.store.read_inline_checked(v)?;
                Ok(b[*off as usize..(*off + *len) as usize].to_vec())
            }
        }
    }

    fn versions(&self, b: &str, k: &str) -> Option<&Vec<Version>> {
        self.store.objects.get(&(b.to_string(), k.to_string()))
    }

    /// The version a request names (`versionId`), or the newest.
    fn find(&self, b: &str, k: &str, vid: Option<&str>) -> Result<&Version, Resp> {
        let vs = self.versions(b, k);
        match vid {
            None => {
                let v = vs.and_then(|vs| vs.last()).ok_or_else(|| err(404, "NoSuchKey", "no such key"))?;
                if v.delete_marker {
                    return Err(err(404, "NoSuchKey", "no such key").h("x-amz-delete-marker", "true").h("x-amz-version-id", vid_str(v)));
                }
                Ok(v)
            }
            Some(id) => {
                let v = vs
                    .and_then(|vs| vs.iter().find(|v| if id == "null" { v.null } else { format!("{:016x}", v.vid) == id }))
                    .ok_or_else(|| err(404, "NoSuchVersion", "no such version"))?;
                Ok(v)
            }
        }
    }

    // ------------------------------------------------------- dispatch --

    pub fn begin(&mut self, req: &Req) -> Begin {
        // The admin calls carry the secret itself (x-objstore-secret), not
        // a signature.
        if let Some(what) = req.path.strip_prefix("/_objstore/") {
            return Begin::Respond(self.admin(req, what));
        }
        if let Some(k) = &self.keys {
            if let Err(code) = auth::check(k, &req.method, &req.raw_path, &req.query, &req.headers) {
                return Begin::Respond(err(403, code, "the request's signature was not accepted"));
            }
        }
        let p = req.path.trim_start_matches('/');
        let (bucket, key) = match p.split_once('/') {
            Some((b, k)) => (b.to_string(), k.to_string()),
            None => (p.to_string(), String::new()),
        };
        let m = req.method.as_str();
        if let Some(c) = self.cluster.as_ref().filter(|c| c.wa.is_some()) {
            // Write-all: every acknowledged change is on this node, so it
            // answers alone, with no peer asked, but only while it holds
            // its lease; and a change is refused at once while a node it
            // must reach is down.
            if !c.read_lease() {
                return Begin::Respond(err(503, "ServiceUnavailable", "this node holds no lease from the others: it may have been left out of a write; try another node"));
            }
            if matches!(m, "PUT" | "POST" | "DELETE") {
                if let Some(why) = c.write_blocked() {
                    return Begin::Respond(err(503, "ServiceUnavailable", &why));
                }
            }
        } else if self.cluster.is_some() {
            let r = if bucket.is_empty() || (key.is_empty() && m == "PUT") {
                self.quorum("", "", true)
            } else if key.is_empty() {
                self.quorum(&bucket, req.q("prefix").unwrap_or(""), false)
            } else if !req.has("uploadId") && matches!(m, "GET" | "HEAD" | "DELETE") {
                self.quorum(&bucket, &key, true)
            } else if self.store.bucket(&bucket).is_none() {
                self.quorum("", "", true)
            } else {
                Ok(())
            };
            if let Err(r) = r {
                return Begin::Respond(r);
            }
            if let Some(src) = req.header("x-amz-copy-source") {
                let src = auth::pct_decode(src, false);
                let src = src.split_once("?versionId=").map_or(src.as_str(), |(s, _)| s).trim_start_matches('/').to_string();
                if let Some((sb, sk)) = src.split_once('/') {
                    if let Err(r) = self.quorum(sb, sk, true) {
                        return Begin::Respond(r);
                    }
                }
            }
        }
        if bucket.is_empty() {
            return Begin::Respond(match m {
                "GET" => self.list_buckets(),
                _ => err(405, "MethodNotAllowed", "method not allowed"),
            });
        }
        if key.is_empty() {
            return self.bucket_op(req, &bucket);
        }
        if m != "PUT" || !req.has("partNumber") {
            if self.store.bucket(&bucket).is_none() {
                return Begin::Respond(err(404, "NoSuchBucket", "no such bucket"));
            }
        }
        match m {
            "GET" | "HEAD" if req.has("uploadId") => Begin::Respond(self.list_parts(req, &bucket, &key)),
            "GET" | "HEAD" => Begin::Respond(self.get(req, &bucket, &key, m == "HEAD")),
            "PUT" if req.has("partNumber") && req.has("uploadId") => self.put_part(req, &bucket, &key),
            "PUT" if req.header("x-amz-copy-source").is_some() => self.copy(req, &bucket, &key),
            "PUT" => self.put(req, &bucket, &key),
            "POST" if req.has("uploads") => self.create_upload(req, &bucket, &key),
            "POST" if req.has("uploadId") => Begin::Collect(8 << 20),
            "DELETE" if req.has("uploadId") => self.abort_upload(req),
            "DELETE" => self.delete_one(req, &bucket, &key),
            _ => Begin::Respond(err(405, "MethodNotAllowed", "method not allowed")),
        }
    }

    /// A request whose whole body was read.
    pub fn small(&mut self, req: &Req, body: Vec<u8>) -> Done {
        let p = req.path.trim_start_matches('/');
        let (bucket, key) = match p.split_once('/') {
            Some((b, k)) => (b.to_string(), k.to_string()),
            None => (p.to_string(), String::new()),
        };
        let body = String::from_utf8_lossy(&body).into_owned();
        match req.method.as_str() {
            "POST" if req.has("uploadId") => self.complete(req, &bucket, &key, &body),
            "POST" if req.has("delete") => self.delete_many(&bucket, &body),
            "PUT" if req.has("versioning") => self.set_versioning(&bucket, &body),
            "PUT" => self.create_bucket(&bucket),
            _ => Done::Respond(err(405, "MethodNotAllowed", "method not allowed")),
        }
    }

    fn admin(&mut self, req: &Req, what: &str) -> Resp {
        if let Some(k) = &self.keys {
            if req.header("x-objstore-secret") != Some(k.secret.as_str()) {
                return err(403, "AccessDenied", "admin calls need x-objstore-secret");
            }
        }
        match what {
            "stats" => {
                let s = self.store.stats();
                Resp::new(200).h("Content-Type", "application/json").with_body(format!(
                    "{{\"extents\":{},\"free\":{},\"sealed\":{},\"live_bytes\":{},\"used_bytes\":{},\"compacted\":{},\"versions\":{},\"chunks\":{},\"tombstones\":{},\"writeall\":{}}}",
                    s.extents,
                    s.free,
                    s.sealed,
                    s.live_bytes,
                    s.used_bytes,
                    s.compacted,
                    s.versions,
                    s.chunks,
                    self.store.tombs.values().map(|t| t.len()).sum::<usize>(),
                    self.cluster.as_ref().map_or_else(|| "null".to_string(), |c| c.status_json())
                ))
            }
            "remove" => {
                let Some(id) = req.q("node").and_then(|n| n.parse::<u8>().ok()) else { return err(400, "InvalidArgument", "remove?node=ID") };
                let Some(c) = self.cluster.as_mut() else { return err(400, "InvalidArgument", "not a cluster") };
                match c.remove(&mut self.store, id) {
                    Ok(m) => Resp::new(200).with_body(m),
                    Err(e) => err(400, "InvalidArgument", &e),
                }
            }
            "gc" => match self.store.gc(req.q("percent").and_then(|p| p.parse().ok()).unwrap_or(50), usize::MAX) {
                Ok(n) => Resp::new(200).with_body(format!("{{\"compacted\":{n}}}")),
                Err(e) => store_err(e),
            },
            "scrub" => {
                let bad = self.store.scrub();
                Resp::new(200).with_body(format!("{{\"bad\":{}}}", bad.len()))
            }
            _ => err(404, "NoSuchKey", "no such admin call"),
        }
    }

    // -------------------------------------------------------- buckets --

    fn list_buckets(&self) -> Resp {
        let mut x = format!("{HEAD}<ListAllMyBucketsResult {NS}><Owner><ID>objstore</ID><DisplayName>objstore</DisplayName></Owner><Buckets>");
        for (b, _) in self.store.buckets.values().filter(|(b, _)| b.exists) {
            x.push_str(&format!("<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>", esc(&b.name), iso(b.created_ms)));
        }
        x.push_str("</Buckets></ListAllMyBucketsResult>");
        Resp::xml(200, x)
    }

    fn bucket_op(&mut self, req: &Req, bucket: &str) -> Begin {
        let exists = self.store.bucket(bucket).cloned();
        let m = req.method.as_str();
        if m == "PUT" {
            if req.has("versioning") {
                return Begin::Collect(64 << 10);
            }
            if req.query.iter().any(|(k, _)| k != "x-id") {
                return Begin::Respond(err(501, "NotImplemented", "this bucket setting is not supported"));
            }
            return Begin::Collect(64 << 10);
        }
        let Some(b) = exists else { return Begin::Respond(err(404, "NoSuchBucket", "no such bucket")) };
        Begin::Respond(match m {
            "HEAD" => Resp::new(200).h("x-amz-bucket-region", self.region.clone()),
            "GET" if req.has("location") => Resp::xml(200, format!("{HEAD}<LocationConstraint {NS}>{}</LocationConstraint>", esc(&self.region))),
            "GET" if req.has("versioning") => {
                let st = match b.versioning {
                    1 => "<Status>Enabled</Status>",
                    2 => "<Status>Suspended</Status>",
                    _ => "",
                };
                Resp::xml(200, format!("{HEAD}<VersioningConfiguration {NS}>{st}</VersioningConfiguration>"))
            }
            "GET" if req.has("versions") => self.list_versions(req, bucket),
            "GET" if req.has("uploads") => self.list_uploads(bucket),
            "GET" if req.query.iter().all(|(k, _)| ["list-type", "prefix", "delimiter", "max-keys", "continuation-token", "start-after", "marker", "encoding-type", "fetch-owner", "x-id"].contains(&k.as_str())) => {
                self.list(req, bucket)
            }
            "GET" => err(501, "NotImplemented", "this bucket call is not supported"),
            "POST" if req.has("delete") => return Begin::Collect(4 << 20),
            "DELETE" if req.query.is_empty() => {
                let any = self.store.objects.range((bucket.to_string(), String::new())..).next().is_some_and(|((b, _), _)| b == bucket);
                if any || self.store.uploads.values().any(|u| u.bucket == bucket) {
                    err(409, "BucketNotEmpty", "the bucket is not empty")
                } else {
                    let mut r = b.clone();
                    r.exists = false;
                    return Begin::Done(Done::Commit {
                        chunks: false,
                        f: Box::new(move |s3: &mut S3| match s3.store.put_bucket(r) {
                            Ok(()) => Resp::new(204),
                            Err(e) => store_err(e),
                        }),
                    });
                }
            }
            _ => err(405, "MethodNotAllowed", "method not allowed"),
        })
    }

    fn create_bucket(&mut self, bucket: &str) -> Done {
        if !valid_bucket(bucket) {
            return Done::Respond(err(400, "InvalidBucketName", "bucket names are 3 to 63 lower-case letters, digits, dots and hyphens"));
        }
        if self.store.bucket(bucket).is_some() {
            return Done::Respond(err(409, "BucketAlreadyOwnedByYou", "you already own this bucket"));
        }
        let name = bucket.to_string();
        Done::Commit {
            chunks: false,
            f: Box::new(move |s3: &mut S3| {
                let r = BucketRec { name: name.clone(), stamp: 0, exists: true, versioning: 0, created_ms: store::now_ms() };
                match s3.store.put_bucket(r) {
                    Ok(()) => Resp::new(200).h("Location", format!("/{name}")),
                    Err(e) => store_err(e),
                }
            }),
        }
    }

    fn set_versioning(&mut self, bucket: &str, body: &str) -> Done {
        let Some(b) = self.store.bucket(bucket).cloned() else { return Done::Respond(err(404, "NoSuchBucket", "no such bucket")) };
        let v = match xml::one(body, "Status") {
            Some("Enabled") => 1,
            Some("Suspended") => 2,
            _ => return Done::Respond(err(400, "MalformedXML", "Status must be Enabled or Suspended")),
        };
        Done::Commit {
            chunks: false,
            f: Box::new(move |s3: &mut S3| {
                let mut r = b;
                r.versioning = v;
                match s3.store.put_bucket(r) {
                    Ok(()) => Resp::new(200),
                    Err(e) => store_err(e),
                }
            }),
        }
    }

    // -------------------------------------------------------- listing --

    fn list(&self, req: &Req, bucket: &str) -> Resp {
        let v2 = req.q("list-type") == Some("2");
        let prefix = req.q("prefix").unwrap_or("");
        let delim = req.q("delimiter").filter(|d| !d.is_empty());
        let max: usize = req.q("max-keys").and_then(|m| m.parse().ok()).unwrap_or(1000).min(1000);
        let url = req.q("encoding-type") == Some("url");
        let after = if v2 { req.q("continuation-token").or(req.q("start-after")) } else { req.q("marker") }.unwrap_or("").to_string();
        let mut contents = String::new();
        let mut prefixes: Vec<String> = Vec::new();
        let mut n = 0;
        let mut truncated = false;
        let mut last = String::new();
        let start = (bucket.to_string(), if after.as_str() > prefix { after.clone() } else { prefix.to_string() });
        for ((b, k), vs) in self.store.objects.range(start..) {
            if b != bucket || !k.starts_with(prefix) {
                break;
            }
            if k.as_str() <= after.as_str() && !after.is_empty() {
                continue;
            }
            let Some(v) = vs.last().filter(|v| !v.delete_marker) else { continue };
            if let Some(d) = delim {
                if let Some(i) = k[prefix.len()..].find(d) {
                    let cp = &k[..prefix.len() + i + d.len()];
                    if prefixes.last().map(|p| p.as_str()) == Some(cp) {
                        continue;
                    }
                    if cp <= after.as_str() && after.starts_with(cp) {
                        continue;
                    }
                    if n == max {
                        truncated = true;
                        break;
                    }
                    prefixes.push(cp.to_string());
                    last = cp.to_string();
                    n += 1;
                    continue;
                }
            }
            if n == max {
                truncated = true;
                break;
            }
            contents.push_str(&format!(
                "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
                esc(&kenc(k, url)),
                iso(v.mtime_ms),
                esc(&quote(&v.etag)),
                v.size
            ));
            last = k.clone();
            n += 1;
        }
        // A common prefix covers every key under it: continue past them all.
        let next = if prefixes.last() == Some(&last) { format!("{last}\u{10ffff}") } else { last.clone() };
        let mut x = format!("{HEAD}<ListBucketResult {NS}><Name>{}</Name><Prefix>{}</Prefix>", esc(bucket), esc(&kenc(prefix, url)));
        if v2 {
            x.push_str(&format!("<KeyCount>{n}</KeyCount>"));
            if let Some(t) = req.q("continuation-token") {
                x.push_str(&format!("<ContinuationToken>{}</ContinuationToken>", esc(t)));
            }
            if let Some(t) = req.q("start-after") {
                x.push_str(&format!("<StartAfter>{}</StartAfter>", esc(&kenc(t, url))));
            }
            if truncated {
                x.push_str(&format!("<NextContinuationToken>{}</NextContinuationToken>", esc(&next)));
            }
        } else {
            x.push_str(&format!("<Marker>{}</Marker>", esc(&kenc(&after, url))));
            if truncated && delim.is_some() {
                x.push_str(&format!("<NextMarker>{}</NextMarker>", esc(&kenc(&last, url))));
            }
        }
        if let Some(d) = delim {
            x.push_str(&format!("<Delimiter>{}</Delimiter>", esc(&kenc(d, url))));
        }
        if url {
            x.push_str("<EncodingType>url</EncodingType>");
        }
        x.push_str(&format!("<MaxKeys>{max}</MaxKeys><IsTruncated>{truncated}</IsTruncated>{contents}"));
        for p in prefixes {
            x.push_str(&format!("<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>", esc(&kenc(&p, url))));
        }
        x.push_str("</ListBucketResult>");
        Resp::xml(200, x)
    }

    fn list_versions(&self, req: &Req, bucket: &str) -> Resp {
        let prefix = req.q("prefix").unwrap_or("");
        let max: usize = req.q("max-keys").and_then(|m| m.parse().ok()).unwrap_or(1000).min(1000);
        let url = req.q("encoding-type") == Some("url");
        let key_marker = req.q("key-marker").unwrap_or("").to_string();
        let vid_marker = req.q("version-id-marker").unwrap_or("").to_string();
        let mut body = String::new();
        let mut n = 0;
        let mut next: Option<(String, String)> = None;
        'keys: for ((b, k), vs) in self.store.objects.range((bucket.to_string(), prefix.to_string())..) {
            if b != bucket || !k.starts_with(prefix) {
                break;
            }
            if !key_marker.is_empty() && k.as_str() < key_marker.as_str() {
                continue;
            }
            let newest = vs.last().map(|v| v.vid);
            let mut past_marker = vid_marker.is_empty() || k.as_str() != key_marker.as_str();
            if !key_marker.is_empty() && k.as_str() == key_marker.as_str() && vid_marker.is_empty() {
                continue;
            }
            for v in vs.iter().rev() {
                if !past_marker {
                    if vid_str(v) == vid_marker {
                        past_marker = true;
                    }
                    continue;
                }
                if n == max {
                    next = Some((k.clone(), vid_str(v)));
                    break 'keys;
                }
                let latest = Some(v.vid) == newest;
                if v.delete_marker {
                    body.push_str(&format!(
                        "<DeleteMarker><Key>{}</Key><VersionId>{}</VersionId><IsLatest>{latest}</IsLatest><LastModified>{}</LastModified></DeleteMarker>",
                        esc(&kenc(k, url)),
                        vid_str(v),
                        iso(v.mtime_ms)
                    ));
                } else {
                    body.push_str(&format!(
                        "<Version><Key>{}</Key><VersionId>{}</VersionId><IsLatest>{latest}</IsLatest><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Version>",
                        esc(&kenc(k, url)),
                        vid_str(v),
                        iso(v.mtime_ms),
                        esc(&quote(&v.etag)),
                        v.size
                    ));
                }
                n += 1;
            }
        }
        let mut x = format!(
            "{HEAD}<ListVersionsResult {NS}><Name>{}</Name><Prefix>{}</Prefix><KeyMarker>{}</KeyMarker><VersionIdMarker>{}</VersionIdMarker><MaxKeys>{max}</MaxKeys><IsTruncated>{}</IsTruncated>",
            esc(bucket),
            esc(&kenc(prefix, url)),
            esc(&kenc(&key_marker, url)),
            esc(&vid_marker),
            next.is_some()
        );
        // The next page starts at the version not yet shown: name the one before it.
        if let Some((k, _)) = &next {
            // Find the version shown just before `next` on this key, if any.
            let vs = self.store.objects.get(&(bucket.to_string(), k.clone())).cloned().unwrap_or_default();
            let pos = vs.iter().rev().position(|v| Some(vid_str(v)) == next.as_ref().map(|n| n.1.clone())).unwrap_or(0);
            if pos == 0 {
                // The first version of this key was not shown: continue from the key before.
                x.push_str(&format!("<NextKeyMarker>{}</NextKeyMarker><NextVersionIdMarker></NextVersionIdMarker>", esc(&kenc(&prev_key(&self.store.objects, bucket, k), url))));
            } else {
                let shown = &vs[vs.len() - pos];
                x.push_str(&format!("<NextKeyMarker>{}</NextKeyMarker><NextVersionIdMarker>{}</NextVersionIdMarker>", esc(&kenc(k, url)), vid_str(shown)));
            }
        }
        if url {
            x.push_str("<EncodingType>url</EncodingType>");
        }
        x.push_str(&body);
        x.push_str("</ListVersionsResult>");
        Resp::xml(200, x)
    }

    fn list_uploads(&self, bucket: &str) -> Resp {
        let mut x = format!("{HEAD}<ListMultipartUploadsResult {NS}><Bucket>{}</Bucket><IsTruncated>false</IsTruncated>", esc(bucket));
        for u in self.store.uploads.values().filter(|u| u.bucket == bucket) {
            x.push_str(&format!("<Upload><Key>{}</Key><UploadId>{}</UploadId><Initiated>{}</Initiated></Upload>", esc(&u.key), u.id, iso(u.created_ms)));
        }
        x.push_str("</ListMultipartUploadsResult>");
        Resp::xml(200, x)
    }

    fn list_parts(&self, req: &Req, bucket: &str, key: &str) -> Resp {
        let Some(u) = req.q("uploadId").and_then(|i| i.parse::<u64>().ok()).and_then(|i| self.store.uploads.get(&i)) else {
            return err(404, "NoSuchUpload", "no such upload");
        };
        let mut x = format!("{HEAD}<ListPartsResult {NS}><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId><IsTruncated>false</IsTruncated>", esc(bucket), esc(key), u.id);
        for (n, p) in &u.parts {
            x.push_str(&format!("<Part><PartNumber>{n}</PartNumber><ETag>{}</ETag><Size>{}</Size></Part>", esc(&quote(&p.etag)), p.size));
        }
        x.push_str("</ListPartsResult>");
        Resp::xml(200, x)
    }

    // -------------------------------------------------------- objects --

    fn get(&self, req: &Req, bucket: &str, key: &str, head: bool) -> Resp {
        let v = match self.find(bucket, key, req.q("versionId")) {
            Ok(v) => v,
            Err(r) => return r,
        };
        if v.delete_marker {
            return err(405, "MethodNotAllowed", "the version is a delete marker").h("x-amz-delete-marker", "true").h("x-amz-version-id", vid_str(v));
        }
        let etag = quote(&v.etag);
        if let Some(m) = req.header("if-match") {
            if m != "*" && !m.split(',').any(|e| e.trim() == etag) {
                return err(412, "PreconditionFailed", "If-Match");
            }
        }
        if let Some(m) = req.header("if-none-match") {
            if m == "*" || m.split(',').any(|e| e.trim() == etag) {
                return Resp::new(304).h("ETag", etag);
            }
        }
        if let Some(t) = req.header("if-modified-since").and_then(xml::parse_http_date) {
            if v.mtime_ms / 1000 * 1000 <= t && req.header("if-none-match").is_none() {
                return Resp::new(304).h("ETag", etag);
            }
        }
        if let Some(t) = req.header("if-unmodified-since").and_then(xml::parse_http_date) {
            if v.mtime_ms / 1000 * 1000 > t {
                return err(412, "PreconditionFailed", "If-Unmodified-Since");
            }
        }
        let size = v.size;
        let (mut from, mut to, mut partial) = (0u64, size, false);
        if let Some(r) = req.header("range").and_then(|r| r.strip_prefix("bytes=")) {
            if !r.contains(',') {
                let (a, b) = r.split_once('-').unwrap_or((r, ""));
                let range = match (a.trim().parse::<u64>().ok(), b.trim().parse::<u64>().ok()) {
                    (Some(a), Some(b)) if a <= b => Some((a, (b + 1).min(size))),
                    (Some(a), None) => Some((a, size)),
                    (None, Some(n)) => Some((size.saturating_sub(n), size)),
                    _ => None,
                };
                if let Some((a, b)) = range {
                    if a >= size {
                        return err(416, "InvalidRange", "the range is not satisfiable").h("Content-Range", format!("bytes */{size}"));
                    }
                    (from, to, partial) = (a, b, true);
                }
            }
        }
        let mut r = Resp::new(if partial { 206 } else { 200 })
            .h("ETag", etag)
            .h("Last-Modified", xml::http_date(v.mtime_ms))
            .h("Accept-Ranges", "bytes")
            .h("Content-Type", if v.ctype.is_empty() { "binary/octet-stream".to_string() } else { v.ctype.clone() });
        if !v.null {
            r = r.h("x-amz-version-id", vid_str(v));
        }
        for (k, val) in &v.meta {
            r = r.h(k, val.clone());
        }
        if partial {
            r = r.h("Content-Range", format!("bytes {from}-{}/{size}", to - 1));
        }
        if head {
            r.body = Body::Head(to - from);
            return r;
        }
        let mut pieces = VecDeque::new();
        match &v.body {
            SBody::Inline { .. } => {
                // Inline objects are at most 1 MiB: one piece, read whole.
                if to > from {
                    pieces.push_back(Piece::Inline { bucket: bucket.into(), key: key.into(), vid: v.vid, off: from, len: to - from });
                }
            }
            SBody::Chunks(cs) => {
                let mut at = 0u64;
                for c in cs {
                    let (a, b) = (at, at + c.len as u64);
                    if b > from && a < to {
                        let off = from.max(a) - a;
                        let end = to.min(b) - a;
                        pieces.push_back(Piece::Chunk { c: *c, off, len: end - off });
                    }
                    at = b;
                }
            }
        }
        r.body = Body::Pieces(pieces, to - from);
        r
    }

    fn put(&mut self, req: &Req, bucket: &str, key: &str) -> Begin {
        if key.len() > 1024 {
            return Begin::Respond(err(400, "KeyTooLongError", "keys are at most 1024 bytes"));
        }
        match PutSink::new(self, req, bucket, key, None) {
            Ok(s) => Begin::Stream(Box::new(s)),
            Err(r) => Begin::Respond(r),
        }
    }

    fn put_part(&mut self, req: &Req, bucket: &str, key: &str) -> Begin {
        let n: u32 = match req.q("partNumber").and_then(|n| n.parse().ok()) {
            Some(n) if (1..=10000).contains(&n) => n,
            _ => return Begin::Respond(err(400, "InvalidArgument", "partNumber must be 1 to 10000")),
        };
        let Some(id) = req.q("uploadId").and_then(|i| i.parse::<u64>().ok()).filter(|i| self.store.uploads.contains_key(i)) else {
            return Begin::Respond(err(404, "NoSuchUpload", "no such upload"));
        };
        if req.header("x-amz-copy-source").is_some() {
            return Begin::Respond(err(501, "NotImplemented", "UploadPartCopy is not supported"));
        }
        match PutSink::new(self, req, bucket, key, Some((id, n))) {
            Ok(s) => Begin::Stream(Box::new(s)),
            Err(r) => Begin::Respond(r),
        }
    }

    /// Write version `v` of its key; a null version replaces the key's
    /// other null version. In the commit step.
    fn commit_version(&mut self, mut v: Version, inline: Option<&[u8]>) -> Result<Version, Resp> {
        // Newest wins on every node (a peer applies versions in any
        // order), so a new version's id goes above every one of its key's.
        let top = self.store.newest_vid(&v.bucket, &v.key);
        if v.vid <= top {
            v.vid = self.store.stamp_after(top);
        }
        let olds: Vec<u64> = if v.null { self.versions(&v.bucket, &v.key).map(|vs| vs.iter().filter(|o| o.null).map(|o| o.vid).collect()).unwrap_or_default() } else { Vec::new() };
        let (b, k) = (v.bucket.clone(), v.key.clone());
        let nv = self.store.put_version(v, inline).map_err(store_err)?;
        for o in olds {
            self.store.forget(&b, &k, o).map_err(store_err)?;
        }
        Ok(nv)
    }

    fn new_version(&mut self, bucket: &str, key: &str) -> Version {
        let null = self.store.bucket(bucket).map_or(true, |b| b.versioning != 1);
        Version {
            vid: self.store.stamp(),
            bucket: bucket.into(),
            key: key.into(),
            delete_marker: false,
            null,
            size: 0,
            mtime_ms: store::now_ms(),
            etag: String::new(),
            ctype: String::new(),
            meta: Vec::new(),
            body: SBody::Chunks(Vec::new()),
            recs: Vec::new(),
        }
    }

    fn copy(&mut self, req: &Req, bucket: &str, key: &str) -> Begin {
        let src = auth::pct_decode(req.header("x-amz-copy-source").unwrap_or(""), false);
        let (src, vid) = match src.split_once("?versionId=") {
            Some((s, v)) => (s.to_string(), Some(v.to_string())),
            None => (src, None),
        };
        let s = src.trim_start_matches('/');
        let Some((sb, sk)) = s.split_once('/') else { return Begin::Respond(err(400, "InvalidArgument", "x-amz-copy-source is /bucket/key")) };
        let v = match self.find(sb, sk, vid.as_deref()) {
            Ok(v) => v.clone(),
            Err(r) => return Begin::Respond(r),
        };
        if v.delete_marker {
            return Begin::Respond(err(400, "InvalidRequest", "the source is a delete marker"));
        }
        let replace = req.header("x-amz-metadata-directive") == Some("REPLACE");
        let inline = match &v.body {
            SBody::Inline { .. } => match self.store.read_inline_checked(&v) {
                Ok(b) => Some(b),
                Err(e) => return Begin::Respond(store_err(e)),
            },
            _ => None,
        };
        let mut nv = self.new_version(bucket, key);
        nv.size = v.size;
        nv.etag = v.etag.clone();
        nv.body = v.body.clone();
        if replace {
            nv.ctype = req.header("content-type").unwrap_or("").to_string();
            nv.meta = user_meta(req);
        } else {
            nv.ctype = v.ctype.clone();
            nv.meta = v.meta.clone();
        }
        if let SBody::Chunks(cs) = &nv.body {
            // Held while the copy waits for its commit.
            let cs = cs.clone();
            for c in &cs {
                *self.store.pinned.entry(c.hash).or_insert(0) += 1;
            }
        }
        Begin::Done(Done::Commit {
            chunks: false,
            f: Box::new(move |s3: &mut S3| {
                let cs = if let SBody::Chunks(cs) = &nv.body { cs.clone() } else { Vec::new() };
                let r = match s3.commit_version(nv, inline.as_deref()) {
                    Ok(v) => {
                        let mut r = Resp::xml(200, format!("{HEAD}<CopyObjectResult><ETag>{}</ETag><LastModified>{}</LastModified></CopyObjectResult>", esc(&quote(&v.etag)), iso(v.mtime_ms)));
                        if !v.null {
                            r = r.h("x-amz-version-id", vid_str(&v));
                        }
                        r
                    }
                    Err(r) => r,
                };
                s3.store.unpin(&cs);
                r
            }),
        })
    }

    /// Delete one key (`versionId`: one version). Records only; synced by
    /// the commit step. (version id named in the answer, delete marker?)
    fn delete_key(&mut self, bucket: &str, key: &str, vid: Option<&str>) -> Result<(Option<String>, bool), Resp> {
        let Some(b) = self.store.bucket(bucket).cloned() else { return Err(err(404, "NoSuchBucket", "no such bucket")) };
        if let Some(id) = vid {
            let Some(v) = self.versions(bucket, key).and_then(|vs| vs.iter().find(|v| vid_str(v) == id)).cloned() else {
                // Not here: in a cluster it may be on its way from a peer,
                // so its tombstone is written (and sent) all the same.
                if let (Some(_), Ok(n)) = (&self.cluster, u64::from_str_radix(id, 16)) {
                    let mut f = store::Enc::default();
                    f.u64(n).str(bucket).str(key);
                    self.store.forget_vid(&f.0).map_err(store_err)?;
                }
                return Ok((Some(id.to_string()), false));
            };
            self.store.forget(bucket, key, v.vid).map_err(store_err)?;
            return Ok((Some(id.to_string()), v.delete_marker));
        }
        if b.versioning == 0 {
            let olds: Vec<u64> = self.versions(bucket, key).map(|vs| vs.iter().map(|v| v.vid).collect()).unwrap_or_default();
            for o in olds {
                self.store.forget(bucket, key, o).map_err(store_err)?;
            }
            return Ok((None, false));
        }
        let mut m = self.new_version(bucket, key);
        m.delete_marker = true;
        let m = self.commit_version(m, Some(&[]))?;
        Ok((Some(vid_str(&m)), true))
    }

    fn delete_one(&mut self, req: &Req, bucket: &str, key: &str) -> Begin {
        let (b, k, vid) = (bucket.to_string(), key.to_string(), req.q("versionId").map(String::from));
        Begin::Done(Done::Commit {
            chunks: false,
            f: Box::new(move |s3: &mut S3| match s3.delete_key(&b, &k, vid.as_deref()) {
                Ok((v, marker)) => {
                    let mut r = Resp::new(204);
                    if let Some(v) = v {
                        r = r.h("x-amz-version-id", v);
                    }
                    if marker {
                        r = r.h("x-amz-delete-marker", "true");
                    }
                    r
                }
                Err(r) => r,
            }),
        })
    }

    fn delete_many(&mut self, bucket: &str, body: &str) -> Done {
        let quiet = xml::one(body, "Quiet") == Some("true");
        let items: Vec<(String, Option<String>)> =
            xml::all(body, "Object").into_iter().map(|o| (xml::unesc(xml::one(o, "Key").unwrap_or("")), xml::one(o, "VersionId").map(String::from))).collect();
        if items.len() > 1000 {
            return Done::Respond(err(400, "MalformedXML", "at most 1000 keys"));
        }
        for (k, _) in &items {
            if let Err(r) = self.quorum(bucket, k, true) {
                return Done::Respond(r);
            }
        }
        let b = bucket.to_string();
        Done::Commit {
            chunks: false,
            f: Box::new(move |s3: &mut S3| {
                let mut x = format!("{HEAD}<DeleteResult {NS}>");
                for (k, v) in items {
                    match s3.delete_key(&b, &k, v.as_deref()) {
                        Ok((vid, marker)) => {
                            if !quiet {
                                x.push_str(&format!("<Deleted><Key>{}</Key>", esc(&k)));
                                if let Some(v) = vid {
                                    x.push_str(&format!("<VersionId>{}</VersionId>", esc(&v)));
                                }
                                if marker {
                                    x.push_str("<DeleteMarker>true</DeleteMarker>");
                                }
                                x.push_str("</Deleted>");
                            }
                        }
                        Err(_) => x.push_str(&format!("<Error><Key>{}</Key><Code>InternalError</Code></Error>", esc(&k))),
                    }
                }
                x.push_str("</DeleteResult>");
                Resp::xml(200, x)
            }),
        }
    }

    // ------------------------------------------------------ multipart --

    fn create_upload(&mut self, req: &Req, bucket: &str, key: &str) -> Begin {
        let (b, k, ct, meta) = (bucket.to_string(), key.to_string(), req.header("content-type").unwrap_or("").to_string(), user_meta(req));
        Begin::Done(Done::Commit {
            chunks: false,
            f: Box::new(move |s3: &mut S3| {
                if let Err(e) = s3.store.maybe_gc() {
                    return store_err(e);
                }
                match s3.store.create_upload(&b, &k, &ct, meta) {
                    Ok(id) => Resp::xml(
                        200,
                        format!("{HEAD}<InitiateMultipartUploadResult {NS}><Bucket>{}</Bucket><Key>{}</Key><UploadId>{id}</UploadId></InitiateMultipartUploadResult>", esc(&b), esc(&k)),
                    ),
                    Err(e) => store_err(e),
                }
            }),
        })
    }

    fn abort_upload(&mut self, req: &Req) -> Begin {
        let Some(id) = req.q("uploadId").and_then(|i| i.parse::<u64>().ok()).filter(|i| self.store.uploads.contains_key(i)) else {
            return Begin::Respond(err(404, "NoSuchUpload", "no such upload"));
        };
        Begin::Done(Done::Commit {
            chunks: false,
            f: Box::new(move |s3: &mut S3| match s3.store.end_upload(id) {
                Ok(()) => Resp::new(204),
                Err(e) => store_err(e),
            }),
        })
    }

    fn complete(&mut self, req: &Req, bucket: &str, key: &str, body: &str) -> Done {
        let Some(u) = req.q("uploadId").and_then(|i| i.parse::<u64>().ok()).and_then(|i| self.store.uploads.get(&i)).cloned() else {
            return Done::Respond(err(404, "NoSuchUpload", "no such upload"));
        };
        let listed: Vec<(u32, String)> = xml::all(body, "Part")
            .into_iter()
            .filter_map(|p| Some((xml::one(p, "PartNumber")?.trim().parse().ok()?, xml::unesc(xml::one(p, "ETag")?).trim().trim_matches('"').to_string())))
            .collect();
        if listed.is_empty() {
            return Done::Respond(err(400, "MalformedXML", "no parts"));
        }
        let mut chunks: Vec<ChunkRef> = Vec::new();
        let mut md5s: Vec<u8> = Vec::new();
        let mut size = 0u64;
        let mut prev = 0u32;
        for (i, (n, etag)) in listed.iter().enumerate() {
            if *n <= prev {
                return Done::Respond(err(400, "InvalidPartOrder", "parts must be in ascending order"));
            }
            prev = *n;
            let Some(p) = u.parts.get(n).filter(|p| p.etag == *etag) else {
                return Done::Respond(err(400, "InvalidPart", &format!("part {n} was not uploaded or its ETag differs")));
            };
            if i + 1 < listed.len() && p.size < 5 << 20 {
                return Done::Respond(err(400, "EntityTooSmall", &format!("part {n} is smaller than 5 MiB")));
            }
            chunks.extend(p.chunks.iter().copied());
            md5s.extend(hex_decode(&p.etag));
            size += p.size;
        }
        let etag = format!("{}-{}", hex(&Md5::digest(&md5s)), listed.len());
        let mut v = self.new_version(bucket, key);
        v.size = size;
        v.etag = etag;
        v.ctype = u.ctype.clone();
        v.meta = u.meta.clone();
        v.body = SBody::Chunks(chunks);
        let id = u.id;
        Done::Commit {
            chunks: false,
            f: Box::new(move |s3: &mut S3| {
                let (b, k) = (v.bucket.clone(), v.key.clone());
                match s3.commit_version(v, None) {
                    Ok(nv) => {
                        if let Err(e) = s3.store.end_upload(id) {
                            return store_err(e);
                        }
                        let mut r = Resp::xml(
                            200,
                            format!(
                                "{HEAD}<CompleteMultipartUploadResult {NS}><Location>/{}/{}</Location><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",
                                esc(&b),
                                esc(&k),
                                esc(&b),
                                esc(&k),
                                esc(&quote(&nv.etag))
                            ),
                        );
                        if !nv.null {
                            r = r.h("x-amz-version-id", vid_str(&nv));
                        }
                        r
                    }
                    Err(r) => r,
                }
            }),
        }
    }
}

fn prev_key(m: &BTreeMap<(String, String), Vec<Version>>, bucket: &str, k: &str) -> String {
    m.range(..(bucket.to_string(), k.to_string())).next_back().filter(|((b, _), _)| b == bucket).map(|((_, k), _)| k.clone()).unwrap_or_default()
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

fn user_meta(req: &Req) -> Vec<(String, String)> {
    req.headers.iter().filter(|(k, _)| k.starts_with("x-amz-meta-")).cloned().collect()
}

impl Resp {
    pub fn with_body(mut self, s: String) -> Resp {
        self.body = Body::Bytes(s.into_bytes());
        self
    }
}

// ------------------------------------------------------------ PUT body --

/// A PUT's body on its way in: cut into chunks as it arrives (the first
/// megabyte held back, so a small object goes in its version record),
/// with its MD5 (the ETag) and SHA-256 (checked against the signed
/// payload hash) taken as it goes.
struct PutSink {
    bucket: String,
    key: String,
    ctype: String,
    meta: Vec<(String, String)>,
    part: Option<(u64, u32)>,
    buf: Vec<u8>,
    chunks: Vec<ChunkRef>,
    size: u64,
    md5: Md5,
    sha: Option<(Sha256, String)>,
    content_md5: Option<String>,
    aws: Option<AwsChunked>,
    tmp: Vec<u8>,
    declared: Option<u64>,
    fence: Option<(String, u64)>,
}

impl PutSink {
    fn new(s3: &mut S3, req: &Req, bucket: &str, key: &str, part: Option<(u64, u32)>) -> Result<PutSink, Resp> {
        let ph = req.header("x-amz-content-sha256").unwrap_or("UNSIGNED-PAYLOAD").to_string();
        let streaming = ph.starts_with("STREAMING-");
        let aws = if streaming || req.header("content-encoding").is_some_and(|e| e.split(',').any(|x| x.trim() == "aws-chunked")) {
            let signer = if ph.starts_with("STREAMING-AWS4-HMAC-SHA256-PAYLOAD") {
                match &s3.keys {
                    Some(k) => Some(auth::check(k, &req.method, &req.raw_path, &req.query, &req.headers).map_err(|c| err(403, c, "signature"))?),
                    None => None,
                }
            } else {
                None
            };
            Some(AwsChunked::new(signer))
        } else {
            None
        };
        let sha = (ph.len() == 64 && ph.bytes().all(|b| b.is_ascii_hexdigit())).then(|| (Sha256::new(), ph.to_ascii_lowercase()));
        let declared = req.header("x-amz-decoded-content-length").and_then(|v| v.parse().ok());
        if declared.or(if aws.is_none() { req.header("content-length").and_then(|v| v.parse().ok()) } else { None }).unwrap_or(0) > 5 << 30 {
            return Err(err(400, "EntityTooLarge", "at most 5 GiB in one PUT"));
        }
        let fence = if part.is_none() { fence_header(req, key)? } else { None };
        if let Some((pre, e)) = &fence {
            let cur = s3.store.fence(bucket, pre);
            if *e < cur {
                return Err(fenced_out(cur));
            }
        }
        if let Err(e) = s3.store.maybe_gc() {
            return Err(store_err(e));
        }
        Ok(PutSink {
            bucket: bucket.into(),
            key: key.into(),
            ctype: req.header("content-type").unwrap_or("").to_string(),
            meta: user_meta(req),
            part,
            buf: Vec::new(),
            chunks: Vec::new(),
            size: 0,
            md5: Md5::new(),
            sha,
            content_md5: req.header("content-md5").map(String::from),
            aws,
            tmp: Vec::new(),
            declared,
            fence,
        })
    }

    fn take(&mut self, s3: &mut S3, data: &[u8]) -> Result<(), Resp> {
        self.md5.update(data);
        if let Some((h, _)) = &mut self.sha {
            sha2::Digest::update(h, data);
        }
        self.size += data.len() as u64;
        self.buf.extend_from_slice(data);
        while self.buf.len() > CHUNK || (self.part.is_some() && self.buf.len() >= CHUNK) {
            let c = s3.store.put_chunk(&self.buf[..CHUNK]).map_err(store_err)?;
            if let Some(cl) = s3.cluster.as_mut() {
                cl.ship_chunk(&mut s3.store, &self.buf[..CHUNK]);
            }
            self.chunks.push(c);
            self.buf.drain(..CHUNK);
        }
        Ok(())
    }
}

impl Sink for PutSink {
    fn feed(&mut self, s3: &mut S3, b: &[u8]) -> Result<(), Resp> {
        if let Some(a) = &mut self.aws {
            self.tmp.clear();
            a.feed(b, &mut self.tmp).map_err(|c| err(if c == "SignatureDoesNotMatch" { 403 } else { 400 }, c, "aws-chunked body"))?;
            let t = std::mem::take(&mut self.tmp);
            let r = self.take(s3, &t);
            self.tmp = t;
            r
        } else {
            self.take(s3, b)
        }
    }

    fn finish(mut self: Box<Self>, s3: &mut S3) -> Done {
        let fail = |s: Box<Self>, s3: &mut S3, r: Resp| {
            s3.store.unpin(&s.chunks);
            Done::Respond(r)
        };
        if let Some(a) = &self.aws {
            if !a.finished() {
                return fail(self, s3, err(400, "IncompleteBody", "the aws-chunked body ended early"));
            }
        }
        if let Some(d) = self.declared {
            if d != self.size {
                return fail(self, s3, err(400, "IncompleteBody", "x-amz-decoded-content-length differs from the body"));
            }
        }
        let md5: [u8; 16] = self.md5.clone().finalize().into();
        if let Some(want) = &self.content_md5 {
            if *want != xml::b64(&md5) {
                return fail(self, s3, err(400, "BadDigest", "Content-MD5 does not match the body"));
            }
        }
        if let Some((h, want)) = self.sha.take() {
            if hex(&sha2::Digest::finalize(h)) != want {
                return fail(self, s3, err(400, "XAmzContentSHA256Mismatch", "x-amz-content-sha256 does not match the body"));
            }
        }
        let etag = hex(&md5);
        let inline = self.chunks.is_empty() && self.part.is_none() && self.buf.len() <= INLINE;
        if !inline && (!self.buf.is_empty() || (self.chunks.is_empty() && self.part.is_none())) {
            match s3.store.put_chunk(&self.buf) {
                Ok(c) => {
                    if let Some(cl) = s3.cluster.as_mut() {
                        cl.ship_chunk(&mut s3.store, &self.buf);
                    }
                    self.chunks.push(c)
                }
                Err(e) => return fail(self, s3, store_err(e)),
            }
            self.buf.clear();
        }
        let wrote = !self.chunks.is_empty();
        let s = *self;
        Done::Commit {
            chunks: wrote,
            f: Box::new(move |s3: &mut S3| {
                let r = match s.part {
                    Some((id, n)) => match s3.store.put_part(id, n, &etag, s.size, s.chunks.clone()) {
                        Ok(()) => Resp::new(200).h("ETag", quote(&etag)),
                        Err(_) if !s3.store.uploads.contains_key(&id) => err(404, "NoSuchUpload", "no such upload"),
                        Err(e) => store_err(e),
                    },
                    None => {
                        if s3.store.bucket(&s.bucket).is_none() {
                            s3.store.unpin(&s.chunks);
                            return err(404, "NoSuchBucket", "no such bucket");
                        }
                        // Checked again here, in the commit step: another
                        // writer may have raised the fence since the start.
                        // A higher epoch is recorded in the same sync as
                        // the version.
                        if let Some((pre, e)) = &s.fence {
                            let cur = s3.store.fence(&s.bucket, pre);
                            if *e < cur {
                                s3.store.unpin(&s.chunks);
                                return fenced_out(cur);
                            }
                            // Raised here if higher; sent to the peers
                            // either way, which check it against theirs.
                            if let Err(x) = s3.store.put_fence(&s.bucket, pre, *e) {
                                s3.store.unpin(&s.chunks);
                                return store_err(x);
                            }
                        }
                        let mut v = s3.new_version(&s.bucket, &s.key);
                        v.size = s.size;
                        v.etag = etag.clone();
                        v.ctype = s.ctype.clone();
                        v.meta = s.meta.clone();
                        v.body = SBody::Chunks(s.chunks.clone());
                        match s3.commit_version(v, if inline { Some(&s.buf) } else { None }) {
                            Ok(nv) => {
                                let mut r = Resp::new(200).h("ETag", quote(&etag));
                                if !nv.null {
                                    r = r.h("x-amz-version-id", vid_str(&nv));
                                }
                                r
                            }
                            Err(r) => r,
                        }
                    }
                };
                s3.store.unpin(&s.chunks);
                r
            }),
        }
    }

    fn abort(self: Box<Self>, s3: &mut S3) {
        s3.store.unpin(&self.chunks);
    }
}
