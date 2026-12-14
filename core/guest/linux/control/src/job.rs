// A tenant's workload, as small as can show which program is running: it
// says its version and its name (its first argument) once a second, a
// system call each time so the watchdog is happy, forever. A capability
// task (`abi=cap`), on ../caprt.
fn run(version: &str) {
    let name = caprt::rt::args().get(1).cloned().unwrap_or_default();
    let mut n: u64 = 0;
    loop {
        n += 1;
        say!("job {version} ({name}): tick {n}");
        caprt::rt::sleep_ms(1000);
    }
}
