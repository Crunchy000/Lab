// A bad release: it starts, says so, and panics. The core restarts it, and
// after three such runs puts the previous program back (deploy rollback).
fn main() {
    let name = std::env::args().nth(1).unwrap_or_default();
    println!("job bad ({name}): starting");
    panic!("job bad ({name}): this release is broken");
}
