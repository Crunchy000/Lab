//! One command line for every node of a set: `nodes=A,B,C` lists the
//! nodes' addresses, in id order, and each node finds its own id there by
//! its own address (a core's from DHCP, or a fixed one), so that one
//! image boots as any of them (sqlrep and objstore both read it).

use std::net::IpAddr;

/// The addresses of `nodes=A,B,C`, in order. At most 64 (the ids a set
/// holds), no address twice.
pub fn parse(list: &str) -> Result<Vec<IpAddr>, String> {
    let mut out: Vec<IpAddr> = Vec::new();
    for w in list.split(',').filter(|w| !w.is_empty()) {
        let ip: IpAddr = w.parse().map_err(|_| format!("nodes=: {w:?} is not an address"))?;
        if out.contains(&ip) {
            return Err(format!("nodes=: {ip} is listed twice"));
        }
        out.push(ip);
    }
    if !(2..=64).contains(&out.len()) {
        return Err(format!("nodes=: 2 to 64 addresses, not {}", out.len()));
    }
    Ok(out)
}

/// This node's id: the place in `nodes` of the one address `is_own` says
/// is this machine's.
pub fn own_id(nodes: &[IpAddr], is_own: impl Fn(IpAddr) -> bool) -> Result<usize, String> {
    let mine: Vec<usize> = (0..nodes.len()).filter(|&i| is_own(nodes[i])).collect();
    match mine[..] {
        [i] => Ok(i),
        [] => Err(format!("nodes=: none of {} is this machine's address", show(nodes))),
        _ => Err(format!("nodes=: more than one of {} is this machine's address", show(nodes))),
    }
}

fn show(nodes: &[IpAddr]) -> String {
    nodes.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn each_node_finds_its_own_place() {
        let n = parse("10.42.1.51,10.42.1.52,10.42.1.53").unwrap();
        for (i, me) in ["10.42.1.51", "10.42.1.52", "10.42.1.53"].iter().enumerate() {
            assert_eq!(own_id(&n, |a| a == ip(me)), Ok(i));
        }
    }

    #[test]
    fn a_machine_not_listed_or_listed_twice_is_refused() {
        let n = parse("10.42.1.51,10.42.1.52,10.42.1.53").unwrap();
        assert!(own_id(&n, |a| a == ip("10.42.1.50")).unwrap_err().contains("none of"));
        assert!(own_id(&n, |_| true).unwrap_err().contains("more than one"));
        assert!(parse("10.42.1.51,10.42.1.51").unwrap_err().contains("twice"));
        assert!(parse("10.42.1.51").is_err());
        assert!(parse("10.42.1.51,host").is_err());
    }
}
