// A tenant's workload, as small as can show which program is running: it
// says its version and its name (its first argument) once a second, a
// syscall each time so the watchdog is happy, forever.
fn run(version: &str) {
    let name = std::env::args().nth(1).unwrap_or_default();
    let mut n: u64 = 0;
    loop {
        n += 1;
        println!("job {version} ({name}): tick {n}");
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
}
