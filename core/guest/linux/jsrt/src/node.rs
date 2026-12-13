//! The Node modules written in JS (src/node/*.js), and stubs for the ones
//! a task can't have: no files, sockets or processes of its own (the
//! gateway does its I/O). A stub's functions throw an Error with code
//! ERR_JSRT_UNSUPPORTED when called, so a library that only imports one
//! still loads.

use alloc::{format, string::String};
use rquickjs::{Ctx, Module};

const JS: &[(&[&str], &str)] = &[
    (&["path", "node:path", "path/posix", "node:path/posix"], include_str!("node/path.js")),
    (&["util", "node:util"], include_str!("node/util.js")),
    (&["os", "node:os"], include_str!("node/os.js")),
    (&["process", "node:process"], include_str!("node/process.js")),
];

/// Module names, then what they export. A `=` entry is a value, not a
/// stub function.
const STUBS: &[(&[&str], &[&str])] = &[
    (
        &["fs", "node:fs"],
        &[
            "readFileSync", "writeFileSync", "appendFileSync", "statSync", "lstatSync", "readdirSync",
            "mkdirSync", "rmSync", "unlinkSync", "accessSync", "realpathSync", "openSync", "closeSync",
            "readSync", "writeSync", "readFile", "writeFile", "appendFile", "stat", "lstat", "readdir",
            "mkdir", "rm", "unlink", "access", "realpath", "open", "close", "createReadStream",
            "createWriteStream", "watch", "existsSync=() => false", "exists=(_, cb) => queueMicrotask(() => cb(false))",
            "constants={ F_OK: 0, R_OK: 4, W_OK: 2, X_OK: 1 }",
        ],
    ),
    (
        &["fs/promises", "node:fs/promises"],
        &["readFile", "writeFile", "appendFile", "stat", "lstat", "readdir", "mkdir", "rm", "unlink", "access", "realpath", "open"],
    ),
    (&["child_process", "node:child_process"], &["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]),
    (
        &["net", "node:net"],
        &[
            "createServer", "createConnection", "connect", "Socket", "Server",
            "isIPv4=(s) => /^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$/.test(s)",
            "isIPv6=(s) => { try { return new URL(`http://[${s}]/`).hostname.length > 2; } catch { return false; } }",
            "isIP=(s) => (isIPv4(s) ? 4 : isIPv6(s) ? 6 : 0)",
        ],
    ),
    (&["http", "node:http", "https", "node:https"], &["createServer", "request", "get", "Agent", "Server"]),
    (&["http2", "node:http2"], &["connect", "createServer", "createSecureServer"]),
    (&["dns", "node:dns"], &["lookup", "resolve", "resolve4", "resolve6", "reverse"]),
    (&["tls", "node:tls"], &["connect", "createServer", "createSecureContext"]),
    (&["dgram", "node:dgram"], &["createSocket"]),
    (&["worker_threads", "node:worker_threads"], &["Worker", "isMainThread=true", "parentPort=null", "workerData=null", "threadId=0"]),
    (&["cluster", "node:cluster"], &["fork", "isPrimary=true", "isMaster=true", "isWorker=false"]),
    (&["vm", "node:vm"], &["runInNewContext", "runInThisContext", "createContext", "Script"]),
];

fn stub(module: &str, names: &[&str]) -> String {
    let mut s = format!(
        "const u = (n) => function () {{ const e = new Error(`{module}.${{n}} is not available in jsrt: a task has no files, sockets or processes of its own`); e.code = \"ERR_JSRT_UNSUPPORTED\"; throw e; }};\n"
    );
    let mut all = String::new();
    for n in names {
        match n.split_once('=') {
            Some((k, v)) => s.push_str(&format!("export const {k} = {v};\n")),
            None => s.push_str(&format!("export const {n} = u(\"{n}\");\n")),
        }
        let k = n.split_once('=').map_or(*n, |(k, _)| k);
        all.push_str(k);
        all.push_str(", ");
    }
    s.push_str(&format!("export default {{ {all} }};\n"));
    s
}

/// The first name holds the module; the others re-export it, so `path`
/// and `node:path` are one object.
fn aliases(ctx: &Ctx<'_>, names: &[&str]) -> rquickjs::Result<()> {
    for n in &names[1..] {
        let src = format!("export * from \"{0}\";\nexport {{ default }} from \"{0}\";\n", names[0]);
        Module::declare(ctx.clone(), *n, src)?;
    }
    Ok(())
}

pub fn declare(ctx: &Ctx<'_>) -> rquickjs::Result<()> {
    for (names, src) in JS {
        Module::declare(ctx.clone(), names[0], *src)?;
        aliases(ctx, names)?;
    }
    for (names, exports) in STUBS {
        Module::declare(ctx.clone(), names[0], stub(names[0], exports))?;
        aliases(ctx, names)?;
    }
    Ok(())
}
