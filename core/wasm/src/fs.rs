//! Path and directory helpers over the task filesystem (`machine.rs`: the
//! names here, the contents and limits in the verified `files::Store`).
//! Trusted, unverified glue.

use alloc::string::String;
use alloc::vec::Vec;

use crate::machine::{m, wall_ns, Entry, Node};

/// Join `rel` onto directory `base` (both as the task gives them) and
/// normalise. The normalising is the verified `policy::normalize`: what it
/// returns is absolute with no `.`, `..` or empty component, so the name
/// below (the same without its leading `/`; "" for the root) can never
/// reach outside the task's root, whatever `rel` holds.
pub(crate) fn join(base: &str, rel: &str) -> String {
    let mut p: Vec<u8> = Vec::new();
    if !rel.starts_with('/') {
        p.push(b'/');
        p.extend_from_slice(base.as_bytes());
        p.push(b'/');
    }
    p.extend_from_slice(rel.as_bytes());
    let n = crate::policy::normalize(&p);
    // Splitting at '/' keeps whole UTF-8 sequences, so this is valid UTF-8.
    let name = n.get(1..).unwrap_or(&[]);
    String::from_utf8(name.to_vec()).unwrap_or_default()
}

pub(crate) fn find(path: &str) -> Option<(usize, Node)> {
    if path.is_empty() {
        return Some((usize::MAX, Node::Dir));
    }
    let mut k = 0usize;
    for e in &m().names {
        if e.name == path {
            return Some((k, e.node));
        }
        k = k.saturating_add(1);
    }
    None
}

pub(crate) fn parent_ok(path: &str) -> bool {
    match path.rfind('/') {
        None => true,
        Some(i) => matches!(path.get(..i).and_then(find), Some((_, Node::Dir))),
    }
}

pub(crate) fn touch(path: &str) {
    if let Some(e) = m().names.iter_mut().find(|e| e.name == path) {
        e.mtime_ns = wall_ns();
    }
}

/// `Vec::remove` without its out-of-range panic: an index past the end removes nothing.
pub(crate) fn remove_at<T>(v: &mut Vec<T>, k: usize) {
    let mut i = 0usize;
    v.retain(|_| {
        let keep = i != k;
        i = i.saturating_add(1);
        keep
    });
}

/// Replace or append to a file with `scratch` (the shell's `>` and `>>`).
/// `scratch` holds `[path_len u32][path][data]`. Returns 0, or a
/// `wasi:filesystem` error-code plus one.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn fs_put(append: u32) -> i32 {
    let code = |c: u8| i32::from(c).saturating_add(1);
    let b = unsafe { core::mem::take(&mut crate::machine::SCRATCH) };
    let mut rd = crate::machine::Rd::new(&b);
    let Some(n) = rd.u32() else { return code(crate::p3::E_INVALID) };
    let Some(Ok(path)) = rd.take(n as usize).map(core::str::from_utf8) else { return code(crate::p3::E_INVALID) };
    let data = rd.rest();
    let path = join("", path);
    let mm = m();
    let id = match find(&path) {
        Some((_, Node::Dir)) => return code(crate::p3::E_IS_DIRECTORY),
        Some((_, Node::File(id))) => id,
        None => {
            if !parent_ok(&path) {
                return code(crate::p3::E_NO_ENTRY);
            }
            match mm.store.create(&[]) {
                Ok(id) => {
                    mm.names.push(Entry { name: path.clone(), node: Node::File(id), mtime_ns: wall_ns() });
                    id
                }
                Err(e) => return code(crate::p3::fs_err(e)),
            }
        }
    };
    let at = if append != 0 {
        mm.store.size(id).unwrap_or(0) as u64
    } else {
        if let Err(e) = mm.store.truncate(id, 0) {
            return code(crate::p3::fs_err(e));
        }
        0
    };
    mm.dirty = true;
    touch(&path);
    match mm.store.write(id, at, data) {
        Ok(_) => 0,
        Err(e) => code(crate::p3::fs_err(e)),
    }
}
