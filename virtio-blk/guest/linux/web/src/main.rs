//! An ordinary tokio HTTP/1.1 server (current-thread runtime) running at EL0
//! under the isolation core. Nothing here knows about the core: it uses std,
//! tokio and sockets, which reach the core as Linux syscalls on smoltcp.
//!
//! Routes: / and /big (a 256 KiB body), /panic, /attack (reads core memory),
//! /attack-syscalls (bad pointers, each must fail EFAULT), /hang, /quit.

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn raw_syscall_efault() -> String {
    // Each of these asks the core to read or write memory the app may not touch.
    let mut out = String::new();
    let bad: [(&str, *const u8, usize); 4] = [
        ("core code", 0x4008_0000 as *const u8, 64),
        ("device registers", 0x0a00_0000 as *const u8, 64),
        ("dma region", 0x4100_0000 as *const u8, 64),
        ("wrapping length", 0x4800_0000 as *const u8, usize::MAX),
    ];
    for (name, p, len) in bad {
        let r = unsafe { libc::write(1, p as *const libc::c_void, len) };
        let e = std::io::Error::last_os_error().raw_os_error();
        let ok = r < 0 && e == Some(libc::EFAULT);
        out += &format!("{name}: {}\n", if ok { "refused" } else { "ALLOWED" });
    }
    out
}

async fn handle(mut s: TcpStream, hits: u64) -> std::io::Result<bool> {
    let mut buf = [0u8; 2048];
    let mut n = 0;
    loop {
        let k = s.read(&mut buf[n..]).await?;
        if k == 0 {
            return Ok(false);
        }
        n += k;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") || n == buf.len() {
            break;
        }
    }
    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
    let path = req.split_whitespace().nth(1).unwrap_or("/");
    let (body, quit): (Vec<u8>, bool) = match path {
        "/" => (format!("Hello from tokio at EL0 under the verified core\nrequests: {hits}\n").into_bytes(), false),
        "/big" => ((0..256 * 1024).map(|i| (i % 251) as u8).collect(), false),
        "/attack-syscalls" => (raw_syscall_efault().into_bytes(), false),
        "/attack" => {
            let v = unsafe { std::ptr::read_volatile(0x4008_0000 as *const u8) };
            (format!("read core memory: {v}\n").into_bytes(), false)
        }
        "/panic" => panic!("requested panic"),
        "/hang" => loop {
            std::hint::spin_loop();
        },
        "/quit" => (b"bye\n".to_vec(), true),
        _ => (b"not found\n".to_vec(), false),
    };
    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
    s.write_all(head.as_bytes()).await?;
    s.write_all(&body).await?;
    s.shutdown().await?;
    Ok(quit)
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let l = TcpListener::bind("0.0.0.0:8080").await.unwrap();
        println!("web: tokio listening on {}", l.local_addr().unwrap());
        let mut hits = 0u64;
        loop {
            let (s, _) = l.accept().await.unwrap();
            hits += 1;
            let quit = tokio::time::timeout(Duration::from_secs(2), handle(s, hits)).await;
            if let Ok(Ok(true)) = quit {
                println!("web: quit requested");
                return;
            }
        }
    });
}
