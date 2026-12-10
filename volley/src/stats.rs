//! Per-worker statistics. Each worker records into its own histograms with
//! no sharing; the coordinator merges them once at the end, as wrk does.

use hdrhistogram::Histogram;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Latency is recorded in microseconds, 1 us to 1 hour, 3 significant digits.
pub fn new_hist() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 3_600_000_000, 3).unwrap()
}

/// Names past this many share one row, so unique URLs cannot grow without end.
const MAX_NAMES: usize = 1000;
const OTHER: &str = "(other names)";

pub struct NameStats {
    pub name: String,
    pub requests: u64,
    pub failures: u64,
    pub hist: Histogram<u64>,
}

pub struct Stats {
    pub names: Vec<NameStats>,
    index: HashMap<String, usize>,
    /// Count per status code, indexed by code (0 to 999).
    pub status: Vec<u64>,
    pub errors: BTreeMap<String, u64>,
    pub bytes: u64,
    pub iterations: u64,
    pub ws_sent: u64,
    pub ws_received: u64,
    /// Only in rate mode: how late each iteration started against its slot.
    pub lag: Histogram<u64>,
}

impl Stats {
    pub fn new() -> Stats {
        Stats {
            names: Vec::new(),
            index: HashMap::new(),
            status: vec![0; 1000],
            errors: BTreeMap::new(),
            bytes: 0,
            iterations: 0,
            ws_sent: 0,
            ws_received: 0,
            lag: new_hist(),
        }
    }

    /// Back to zero (after a warm-up), keeping the names and their ids.
    pub fn reset(&mut self) {
        for n in &mut self.names {
            n.requests = 0;
            n.failures = 0;
            n.hist.reset();
        }
        self.status.iter_mut().for_each(|c| *c = 0);
        self.errors.clear();
        self.bytes = 0;
        self.iterations = 0;
        self.ws_sent = 0;
        self.ws_received = 0;
        self.lag.reset();
    }

    pub fn name_id(&mut self, name: &str) -> usize {
        if let Some(&i) = self.index.get(name) {
            return i;
        }
        if self.names.len() >= MAX_NAMES && name != OTHER {
            return self.name_id_unbounded(OTHER);
        }
        self.name_id_unbounded(name)
    }

    fn name_id_unbounded(&mut self, name: &str) -> usize {
        if let Some(&i) = self.index.get(name) {
            return i;
        }
        let i = self.names.len();
        self.names.push(NameStats { name: name.to_string(), requests: 0, failures: 0, hist: new_hist() });
        self.index.insert(name.to_string(), i);
        i
    }

    #[inline]
    pub fn record(&mut self, id: usize, us: u64, status: u16, bytes: u64, failed: bool) {
        let n = &mut self.names[id];
        n.requests += 1;
        n.failures += failed as u64;
        n.hist.saturating_record(us.max(1));
        self.status[(status as usize).min(999)] += 1;
        self.bytes += bytes;
    }

    /// A timed exchange with no HTTP status (a WebSocket round trip).
    #[cfg_attr(not(any(feature = "python", feature = "js")), allow(dead_code))]
    pub fn record_msg(&mut self, id: usize, us: u64, failed: bool) {
        let n = &mut self.names[id];
        n.requests += 1;
        n.failures += failed as u64;
        n.hist.saturating_record(us.max(1));
    }

    pub fn error(&mut self, id: Option<usize>, what: String) {
        if let Some(id) = id {
            self.names[id].failures += 1;
        }
        *self.errors.entry(what).or_insert(0) += 1;
    }

    pub fn to_wire(&self) -> WireStats {
        WireStats {
            names: self
                .names
                .iter()
                .map(|n| WireName { name: n.name.clone(), requests: n.requests, failures: n.failures, hist: hist_to_wire(&n.hist) })
                .collect(),
            status: self.status.iter().enumerate().filter(|(_, n)| **n > 0).map(|(k, n)| (k as u16, *n)).collect(),
            errors: self.errors.clone(),
            bytes: self.bytes,
            iterations: self.iterations,
            ws_sent: self.ws_sent,
            ws_received: self.ws_received,
            lag: hist_to_wire(&self.lag),
        }
    }
}

fn hist_to_wire(h: &Histogram<u64>) -> Vec<(u64, u64)> {
    h.iter_recorded().map(|v| (v.value_iterated_to(), v.count_at_value())).collect()
}

fn hist_from_wire(h: &mut Histogram<u64>, v: &[(u64, u64)]) {
    for &(val, n) in v {
        h.saturating_record_n(val, n);
    }
}

/// What a worker sends back to the coordinator.
#[derive(Serialize, Deserialize, Default)]
pub struct WireStats {
    pub names: Vec<WireName>,
    pub status: BTreeMap<u16, u64>,
    pub errors: BTreeMap<String, u64>,
    pub bytes: u64,
    pub iterations: u64,
    #[serde(default)]
    pub ws_sent: u64,
    #[serde(default)]
    pub ws_received: u64,
    pub lag: Vec<(u64, u64)>,
}

#[derive(Serialize, Deserialize)]
pub struct WireName {
    pub name: String,
    pub requests: u64,
    pub failures: u64,
    pub hist: Vec<(u64, u64)>,
}

/// Merged results, in the coordinator.
pub struct Merged {
    pub names: Vec<NameStats>,
    pub total: Histogram<u64>,
    pub status: BTreeMap<u16, u64>,
    pub errors: BTreeMap<String, u64>,
    pub bytes: u64,
    pub iterations: u64,
    pub ws_sent: u64,
    pub ws_received: u64,
    pub lag: Histogram<u64>,
}

impl Merged {
    pub fn new() -> Merged {
        Merged {
            names: Vec::new(),
            total: new_hist(),
            status: BTreeMap::new(),
            errors: BTreeMap::new(),
            bytes: 0,
            iterations: 0,
            ws_sent: 0,
            ws_received: 0,
            lag: new_hist(),
        }
    }

    pub fn add(&mut self, w: &WireStats) {
        for n in &w.names {
            let i = match self.names.iter().position(|m| m.name == n.name) {
                Some(i) => i,
                None => {
                    self.names.push(NameStats { name: n.name.clone(), requests: 0, failures: 0, hist: new_hist() });
                    self.names.len() - 1
                }
            };
            let m = &mut self.names[i];
            m.requests += n.requests;
            m.failures += n.failures;
            hist_from_wire(&mut m.hist, &n.hist);
            hist_from_wire(&mut self.total, &n.hist);
        }
        for (k, v) in &w.status {
            *self.status.entry(*k).or_insert(0) += v;
        }
        for (k, v) in &w.errors {
            *self.errors.entry(k.clone()).or_insert(0) += v;
        }
        self.bytes += w.bytes;
        self.iterations += w.iterations;
        self.ws_sent += w.ws_sent;
        self.ws_received += w.ws_received;
        hist_from_wire(&mut self.lag, &w.lag);
    }

    pub fn requests(&self) -> u64 {
        self.names.iter().map(|n| n.requests).sum()
    }

    pub fn failures(&self) -> u64 {
        self.names.iter().map(|n| n.failures).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_two_workers() {
        let mut a = Stats::new();
        let mut b = Stats::new();
        let ia = a.name_id("GET /");
        let ib = b.name_id("GET /");
        let ib2 = b.name_id("POST /x");
        for i in 1..=1000 {
            a.record(ia, i, 200, 10, false);
            b.record(ib, i + 1000, 200, 10, false);
        }
        b.record(ib2, 5, 500, 10, true);
        let mut m = Merged::new();
        m.add(&a.to_wire());
        m.add(&b.to_wire());
        assert_eq!(m.requests(), 2001);
        assert_eq!(m.failures(), 1);
        assert_eq!(m.names.len(), 2);
        assert_eq!(m.status[&200], 2000);
        let p50 = m.total.value_at_quantile(0.5);
        assert!((995..=1005).contains(&p50), "{p50}");
    }
}
