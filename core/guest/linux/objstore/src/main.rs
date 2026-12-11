//! objstore: S3-compatible object storage for an app on the core. Its
//! bytes live on the process's raw disk region (`/dev/region`, from
//! `region=<MiB>` on the core's command line) or, on Linux, in a file.
//!
//!   objstore [file=/dev/region] [size=BYTES] [extent=MiB] [port=9000]
//!            [key=ID secret=SECRET | auth=off] [s3region=us-east-1]
//!
//! Keys also come from OBJSTORE_KEY and OBJSTORE_SECRET.
#[cfg(target_arch = "aarch64")]
use apptcp as _;

mod auth;
mod http;
mod s3;
mod store;
mod xml;
#[cfg(test)]
mod tests;

fn usage(a: &str) -> ! {
    eprintln!("objstore: bad argument {a:?}\nusage: objstore [file=PATH] [size=BYTES] [extent=MiB] [port=N] [key=ID secret=S | auth=off] [s3region=R]");
    std::process::exit(2)
}

fn main() {
    let mut region = "/dev/region".to_string();
    let mut size: Option<u64> = None;
    let mut extent: u64 = 64;
    let mut port: u16 = 9000;
    let mut key = std::env::var("OBJSTORE_KEY").ok();
    let mut secret = std::env::var("OBJSTORE_SECRET").ok();
    let mut auth = true;
    let mut s3region = "us-east-1".to_string();
    for a in std::env::args().skip(1) {
        let (k, v) = a.split_once('=').unwrap_or_else(|| usage(&a));
        let num = || v.parse::<u64>().unwrap_or_else(|_| usage(&a));
        match k {
            "file" => region = v.into(),
            "size" => size = Some(num()),
            "extent" => extent = num(),
            "port" => port = num() as u16,
            "key" => key = Some(v.into()),
            "secret" => secret = Some(v.into()),
            "auth" => auth = v != "off",
            "s3region" => s3region = v.into(),
            _ => usage(&a),
        }
    }
    let keys = match (auth, key, secret) {
        (false, _, _) => None,
        (true, Some(id), Some(secret)) => Some(auth::Keys { id, secret }),
        _ => {
            eprintln!("objstore: give key= and secret= (or OBJSTORE_KEY, OBJSTORE_SECRET), or auth=off");
            std::process::exit(2)
        }
    };
    let disk = store::Disk::open(&region, size).unwrap_or_else(|e| {
        eprintln!("objstore: {region}: {e}");
        std::process::exit(1)
    });
    let t = std::time::Instant::now();
    let st = store::Store::open(disk, extent << 20).unwrap_or_else(|e| {
        eprintln!("objstore: {region}: {e}");
        std::process::exit(1)
    });
    let s = st.stats();
    println!(
        "objstore: {region}: {} extents of {extent} MiB, {} free; {} versions, {} chunks; scanned in {} ms",
        s.extents,
        s.free,
        s.versions,
        s.chunks,
        t.elapsed().as_millis()
    );
    http::serve(s3::S3::new(st, keys, s3region), port)
}
