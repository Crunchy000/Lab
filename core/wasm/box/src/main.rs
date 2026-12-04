//! rbox: a busybox-style multicall binary from uutils coreutils (and
//! ripgrep, as `rg`), built for
//! wasm32-wasip3 (see p3.sh). `rbox APPLET ARGS...` (or argv[0] = APPLET) runs one
//! utility. Everything it does to the outside world goes through WASI 0.3
//! imports, which the browser core answers. Each run is one task.

use std::ffi::OsString;

type Main = fn(std::vec::IntoIter<OsString>) -> i32;

const APPLETS: &[(&str, Main)] = &[
    ("base64", |a| uu_base64::uumain(a)),
    ("basename", |a| uu_basename::uumain(a)),
    ("cat", |a| uu_cat::uumain(a)),
    ("comm", |a| uu_comm::uumain(a)),
    ("cp", |a| uu_cp::uumain(a)),
    ("cut", |a| uu_cut::uumain(a)),
    ("date", |a| uu_date::uumain(a)),
    ("dirname", |a| uu_dirname::uumain(a)),
    ("echo", |a| uu_echo::uumain(a)),
    ("expr", |a| uu_expr::uumain(a)),
    ("factor", |a| uu_factor::uumain(a)),
    ("false", |a| uu_false::uumain(a)),
    ("fold", |a| uu_fold::uumain(a)),
    ("head", |a| uu_head::uumain(a)),
    ("ls", |a| uu_ls::uumain(a)),
    ("mkdir", |a| uu_mkdir::uumain(a)),
    ("mv", |a| uu_mv::uumain(a)),
    ("nl", |a| uu_nl::uumain(a)),
    ("od", |a| uu_od::uumain(a)),
    ("paste", |a| uu_paste::uumain(a)),
    ("printf", |a| uu_printf::uumain(a)),
    ("pwd", |a| uu_pwd::uumain(a)),
    ("rm", |a| uu_rm::uumain(a)),
    ("rmdir", |a| uu_rmdir::uumain(a)),
    ("seq", |a| uu_seq::uumain(a)),
    ("sort", |a| uu_sort::uumain(a)),
    ("tac", |a| uu_tac::uumain(a)),
    ("tail", |a| uu_tail::uumain(a)),
    ("tee", |a| uu_tee::uumain(a)),
    ("touch", |a| uu_touch::uumain(a)),
    ("tr", |a| uu_tr::uumain(a)),
    ("true", |a| uu_true::uumain(a)),
    ("uniq", |a| uu_uniq::uumain(a)),
    ("wc", |a| uu_wc::uumain(a)),
    ("yes", |a| uu_yes::uumain(a)),
    ("uname", |a| uu_uname::uumain(a)),
    ("rg", |a| rg::uumain(a)),
];

fn main() {
    let mut args: Vec<OsString> = std::env::args_os().collect();
    let name = |s: &OsString| s.to_string_lossy().rsplit('/').next().unwrap_or("").to_string();
    let mut applet = args.first().map(name).unwrap_or_default();
    if !APPLETS.iter().any(|(n, _)| *n == applet) {
        args.remove(0);
        applet = args.first().map(name).unwrap_or_default();
    }
    match APPLETS.iter().find(|(n, _)| *n == applet) {
        Some((_, f)) => std::process::exit(f(args.into_iter())),
        None => {
            let list: Vec<&str> = APPLETS.iter().map(|(n, _)| *n).collect();
            eprintln!("rbox: applets: {}", list.join(" "));
            std::process::exit(if applet.is_empty() { 0 } else { 127 });
        }
    }
}
