//! The summary printed at the end, and the same as JSON.

use crate::stats::Merged;
use crate::RunArgs;
use hdrhistogram::Histogram;

fn ms(us: u64) -> String {
    let m = us as f64 / 1000.0;
    if m < 10.0 {
        format!("{m:.2}ms")
    } else if m < 1000.0 {
        format!("{m:.1}ms")
    } else {
        format!("{:.2}s", m / 1000.0)
    }
}

fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn bytes(n: f64) -> String {
    if n >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2} GiB", n / (1024.0 * 1024.0 * 1024.0))
    } else if n >= 1024.0 * 1024.0 {
        format!("{:.1} MiB", n / (1024.0 * 1024.0))
    } else {
        format!("{:.1} KiB", n / 1024.0)
    }
}

fn quantiles(h: &Histogram<u64>) -> String {
    if h.is_empty() {
        return "-".into();
    }
    format!(
        "mean {}  p50 {}  p90 {}  p99 {}  p99.9 {}  max {}",
        ms(h.mean() as u64),
        ms(h.value_at_quantile(0.5)),
        ms(h.value_at_quantile(0.9)),
        ms(h.value_at_quantile(0.99)),
        ms(h.value_at_quantile(0.999)),
        ms(h.max())
    )
}

pub fn print(a: &RunArgs, workers: usize, cpus: &[Option<usize>], m: &Merged) {
    let secs = a.duration.as_secs_f64();
    let reqs = m.requests();
    let fails = m.failures();
    let pinned: Vec<String> = cpus.iter().flatten().map(|c| c.to_string()).collect();
    println!(
        "volley {}  {} worker{}{}, {} connections, {:.0?}, {}",
        a.url,
        workers,
        if workers == 1 { "" } else { "s" },
        if pinned.is_empty() { " (not pinned)".to_string() } else { format!(" on cpus {}", pinned.join(",")) },
        a.connections,
        a.duration,
        match a.rate {
            Some(r) => format!("open model at {r}/s"),
            None => "closed model".into(),
        } + &if a.warmup.is_zero() { String::new() } else { format!(", after {:.0?} unrecorded", a.warmup) }
    );
    println!("  requests   {}  ({:.1}/s)", thousands(reqs), reqs as f64 / secs);
    println!(
        "  failures   {}  ({:.2}%)",
        thousands(fails),
        if reqs > 0 { 100.0 * fails as f64 / reqs as f64 } else if fails > 0 { 100.0 } else { 0.0 }
    );
    println!("  received   {}  ({}/s)", bytes(m.bytes as f64), bytes(m.bytes as f64 / secs));
    println!("  latency    {}", quantiles(&m.total));
    if a.rate.is_some() {
        println!("  start lag  {}", quantiles(&m.lag));
        println!("             (latency counts from each iteration's scheduled start)");
    }
    if a.script.is_some() {
        println!("  iterations {}  ({:.1}/s)", thousands(m.iterations), m.iterations as f64 / secs);
    }
    if m.ws_sent + m.ws_received > 0 {
        println!("  websocket  sent {}  received {}", thousands(m.ws_sent), thousands(m.ws_received));
    }
    let st: Vec<String> = m.status.iter().map(|(k, v)| format!("{k}: {}", thousands(*v))).collect();
    println!("  status     {}", if st.is_empty() { "-".into() } else { st.join("  ") });
    for (k, v) in &m.errors {
        println!("  error      {k}: {}", thousands(*v));
    }
    if m.names.len() > 1 || a.script.is_some() {
        println!();
        let w = m.names.iter().map(|n| n.name.len()).max().unwrap_or(4).clamp(4, 48);
        println!("  {:<w$}  {:>10}  {:>8}  {:>11}  {:>9}  {:>9}  {:>9}", "name", "requests", "failures", "req/s", "p50", "p99", "max");
        for n in &m.names {
            let name: String = n.name.chars().take(w).collect();
            let (p50, p99, max) = if n.hist.is_empty() {
                ("-".into(), "-".into(), "-".into())
            } else {
                (ms(n.hist.value_at_quantile(0.5)), ms(n.hist.value_at_quantile(0.99)), ms(n.hist.max()))
            };
            println!(
                "  {:<w$}  {:>10}  {:>8}  {:>11.1}  {:>9}  {:>9}  {:>9}",
                name,
                thousands(n.requests),
                thousands(n.failures),
                n.requests as f64 / secs,
                p50,
                p99,
                max
            );
        }
    }
}

fn hist_json(h: &Histogram<u64>) -> serde_json::Value {
    if h.is_empty() {
        return serde_json::Value::Null;
    }
    serde_json::json!({
        "mean_us": h.mean(),
        "p50_us": h.value_at_quantile(0.5),
        "p90_us": h.value_at_quantile(0.9),
        "p99_us": h.value_at_quantile(0.99),
        "p999_us": h.value_at_quantile(0.999),
        "max_us": h.max(),
    })
}

pub fn json(a: &RunArgs, workers: usize, m: &Merged) -> String {
    let secs = a.duration.as_secs_f64();
    let v = serde_json::json!({
        "url": a.url,
        "workers": workers,
        "connections": a.connections,
        "duration_s": secs,
        "rate": a.rate,
        "requests": m.requests(),
        "failures": m.failures(),
        "rps": m.requests() as f64 / secs,
        "bytes": m.bytes,
        "iterations": m.iterations,
        "ws_sent": m.ws_sent,
        "ws_received": m.ws_received,
        "latency": hist_json(&m.total),
        "start_lag": if a.rate.is_some() { hist_json(&m.lag) } else { serde_json::Value::Null },
        "status": m.status,
        "errors": m.errors,
        "names": m.names.iter().map(|n| serde_json::json!({
            "name": n.name, "requests": n.requests, "failures": n.failures, "latency": hist_json(&n.hist),
        })).collect::<Vec<_>>(),
    });
    serde_json::to_string_pretty(&v).unwrap()
}
