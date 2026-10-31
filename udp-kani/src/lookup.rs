//! Port-to-socket lookup for unicast IPv4 UDP.
//!
//! Ported from `compute_score()`, `udp4_lib_lookup2()`, `udp4_lib_lookup1()`
//! and `__udp4_lib_lookup()` in net/ipv4/udp.c, and `inet_bound_dev_eq()` in
//! include/net/inet_sock.h.
//!
//! Model simplifications:
//! - The kernel's hash tables are replaced by one slice of sockets in hash
//!   chain order. The kernel's chains only narrow which sockets get scored,
//!   and `compute_score()` rejects every socket whose port or bound address
//!   does not match, so scanning everything gives the same result.
//! - SO_REUSEPORT groups do not exist: `inet_lookup_reuseport()` always
//!   returns NULL, so each socket stands for itself.
//! - The 4-tuple hash (`udp4_lib_lookup4()`), BPF `sk_lookup` programs, and the
//!   rehash race that `udp4_lib_lookup1()` guards against are not modeled.
//!   `udp4_lib_lookup1()` is still ported, and a proof shows that it never
//!   finds anything once the two scored passes have failed.
//! - Ports are kept in host order (the kernel keeps `inet_dport` in network
//!   order and the local port in host order; only equality is used).

use crate::{Ipv4Addr, INADDR_ANY};

/// `sk->sk_family`. An AF_INET6 socket that is not IPV6_V6ONLY also receives
/// IPv4 traffic, at a lower score than an AF_INET socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Family {
    Inet,
    Inet6,
}

/// `sk->sk_state` as UDP uses it: TCP_ESTABLISHED once connect() was called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum SkState {
    Close,
    Established,
}

/// The fields of `struct sock` / `struct inet_sock` / `struct udp_sock` that
/// the lookup reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Sock {
    /// `sock_net(sk)`, as a namespace id.
    pub net: u32,
    /// `sk->sk_family`.
    pub family: Family,
    /// `ipv6_only_sock(sk)`.
    pub ipv6only: bool,
    /// `udp_sk(sk)->udp_port_hash`: the bound local port.
    pub num: u16,
    /// `sk->sk_rcv_saddr`: the bound local address, or INADDR_ANY.
    pub rcv_saddr: Ipv4Addr,
    /// `inet->inet_daddr`: the connected peer address, or 0.
    pub daddr: Ipv4Addr,
    /// `inet->inet_dport`: the connected peer port, or 0.
    pub dport: u16,
    /// `sk->sk_bound_dev_if`: SO_BINDTODEVICE ifindex, or 0 for any device.
    pub bound_dev_if: i32,
    /// `sk->sk_incoming_cpu`.
    pub incoming_cpu: i32,
    /// `sk->sk_state`.
    pub state: SkState,
}

/// The parts of `struct net` and the current CPU that the lookup reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct UdpNet {
    /// Namespace id compared by `net_eq()`.
    pub id: u32,
    /// `net->ipv4.sysctl_udp_l3mdev_accept`.
    pub l3mdev_accept: bool,
    /// `raw_smp_processor_id()`.
    pub cpu: i32,
}

/// The lookup key taken from the IP and UDP headers and the receiving device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Key {
    pub saddr: Ipv4Addr,
    pub sport: u16,
    pub daddr: Ipv4Addr,
    pub dport: u16,
    /// `inet_iif(skb)`.
    pub dif: i32,
    /// `inet_sdif(skb)`: the L3 master device's slave ifindex, or 0.
    pub sdif: i32,
}

/// `inet_bound_dev_eq()` from include/net/inet_sock.h (reached through
/// `udp_sk_bound_dev_eq()` with CONFIG_NET_L3_MASTER_DEV).
pub fn inet_bound_dev_eq(l3mdev_accept: bool, bound_dev_if: i32, dif: i32, sdif: i32) -> bool {
    if bound_dev_if == 0 {
        return sdif == 0 || l3mdev_accept;
    }
    bound_dev_if == dif || bound_dev_if == sdif
}

/// `compute_score()` from net/ipv4/udp.c. Returns -1 if the socket cannot take
/// the packet, otherwise a score where higher means a more specific match.
#[allow(clippy::too_many_arguments)] // same arguments as the kernel function
pub fn compute_score(
    sk: &Sock,
    net: &UdpNet,
    saddr: Ipv4Addr,
    sport: u16,
    daddr: Ipv4Addr,
    hnum: u16,
    dif: i32,
    sdif: i32,
) -> i32 {
    if sk.net != net.id || sk.num != hnum || sk.ipv6only {
        return -1;
    }

    if sk.rcv_saddr != daddr {
        return -1;
    }

    let mut score = if sk.family == Family::Inet { 2 } else { 1 };

    if sk.daddr != 0 {
        if sk.daddr != saddr {
            return -1;
        }
        score += 4;
    }

    if sk.dport != 0 {
        if sk.dport != sport {
            return -1;
        }
        score += 4;
    }

    let dev_match = inet_bound_dev_eq(net.l3mdev_accept, sk.bound_dev_if, dif, sdif);
    if !dev_match {
        return -1;
    }
    if sk.bound_dev_if != 0 {
        score += 4;
    }

    if sk.incoming_cpu == net.cpu {
        score += 1;
    }
    score
}

/// `inet_lookup_reuseport()` stub: no SO_REUSEPORT groups in this model.
fn inet_lookup_reuseport(_sk: usize) -> Option<usize> {
    None
}

/// `udp4_lib_lookup2()` from net/ipv4/udp.c: the highest-scoring socket for
/// local address `daddr`. On a tie the earlier socket in the chain wins.
fn udp4_lib_lookup2(net: &UdpNet, table: &[Sock], k: &Key, daddr: Ipv4Addr) -> Option<usize> {
    let mut result: Option<usize> = None;
    let mut badness = 0;
    let mut i = 0;
    while i < table.len() {
        let sk = &table[i];
        let score = compute_score(sk, net, k.saddr, k.sport, daddr, k.dport, k.dif, k.sdif);
        if score > badness {
            badness = score;

            if sk.state == SkState::Established {
                result = Some(i);
                i += 1;
                continue;
            }

            result = inet_lookup_reuseport(i);
            if result.is_none() {
                result = Some(i);
                i += 1;
                continue;
            }
            // With no reuseport groups the rest of the kernel's reuseport
            // handling (reuseport_has_conns(), rescore) is unreachable.
        }
        i += 1;
    }
    result
}

/// `udp4_lib_lookup1()` from net/ipv4/udp.c: the primary-hash fallback.
fn udp4_lib_lookup1(net: &UdpNet, table: &[Sock], k: &Key) -> Option<usize> {
    let mut result = None;
    let mut badness = 0;
    let mut i = 0;
    while i < table.len() {
        let score = compute_score(
            &table[i], net, k.saddr, k.sport, k.daddr, k.dport, k.dif, k.sdif,
        );
        if score > badness {
            result = Some(i);
            badness = score;
        }
        i += 1;
    }
    result
}

/// `__udp4_lib_lookup()` from net/ipv4/udp.c: find the socket that should
/// receive a unicast datagram. Returns an index into `table`.
pub fn udp4_lib_lookup(net: &UdpNet, table: &[Sock], k: &Key) -> Option<usize> {
    // Lookup connected or non-wildcard socket
    let result = udp4_lib_lookup2(net, table, k, k.daddr);
    if let Some(i) = result {
        if table[i].state == SkState::Established {
            return result;
        }
    }

    // Lookup redirect from BPF: not modeled.

    // Got non-wildcard socket or error on first lookup
    if result.is_some() {
        return result;
    }

    // Lookup wildcard sockets
    let result = udp4_lib_lookup2(net, table, k, INADDR_ANY);
    if result.is_some() {
        return result;
    }

    // Primary hash (destination port) lookup as fallback for the rehash race.
    udp4_lib_lookup1(net, table, k)
}

/// Declarative statement of when socket `sk`, bound to local address `addr`,
/// may receive a packet with key `k`. Used by the proofs.
#[cfg(any(kani, test))]
pub fn accepts(sk: &Sock, net: &UdpNet, k: &Key) -> bool {
    sk.net == net.id
        && !sk.ipv6only
        && sk.num == k.dport
        && (sk.rcv_saddr == k.daddr || sk.rcv_saddr == INADDR_ANY)
        && (sk.daddr == 0 || sk.daddr == k.saddr)
        && (sk.dport == 0 || sk.dport == k.sport)
        && if sk.bound_dev_if == 0 {
            k.sdif == 0 || net.l3mdev_accept
        } else {
            sk.bound_dev_if == k.dif || sk.bound_dev_if == k.sdif
        }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 3;

    fn setup() -> (UdpNet, [Sock; N], Key) {
        (kani::any(), kani::any(), kani::any())
    }

    fn score_at(net: &UdpNet, t: &[Sock], k: &Key, i: usize) -> i32 {
        compute_score(
            &t[i],
            net,
            k.saddr,
            k.sport,
            t[i].rcv_saddr,
            k.dport,
            k.dif,
            k.sdif,
        )
    }

    /// Soundness: a packet is only handed to a socket that accepts it (right
    /// namespace and port, bound to the destination address or INADDR_ANY,
    /// matching connected peer if any, and allowed on the receiving device).
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_lookup_sound() {
        let (net, t, k) = setup();
        if let Some(i) = udp4_lib_lookup(&net, &t, &k) {
            assert!(i < N);
            assert!(accepts(&t[i], &net, &k));
        }
    }

    /// Completeness: if any socket accepts the packet, the lookup finds one.
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_lookup_complete() {
        let (net, t, k) = setup();
        let j: usize = kani::any();
        kani::assume(j < N);
        kani::assume(accepts(&t[j], &net, &k));
        assert!(udp4_lib_lookup(&net, &t, &k).is_some());
    }

    /// A socket bound to the exact destination address always beats one bound
    /// to INADDR_ANY, whatever their scores.
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_specific_address_beats_wildcard() {
        let (net, t, k) = setup();
        let j: usize = kani::any();
        kani::assume(j < N);
        kani::assume(accepts(&t[j], &net, &k) && t[j].rcv_saddr == k.daddr);
        let i = udp4_lib_lookup(&net, &t, &k).unwrap();
        assert_eq!(t[i].rcv_saddr, k.daddr);
    }

    /// Best match: among sockets bound to the same address as the winner,
    /// none scores higher, and on a tie the winner comes first in the chain.
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_lookup_picks_best_score() {
        let (net, t, k) = setup();
        if let Some(i) = udp4_lib_lookup(&net, &t, &k) {
            let j: usize = kani::any();
            kani::assume(j < N && j != i);
            kani::assume(accepts(&t[j], &net, &k) && t[j].rcv_saddr == t[i].rcv_saddr);
            let (si, sj) = (score_at(&net, &t, &k, i), score_at(&net, &t, &k, j));
            assert!(sj <= si);
            if sj == si {
                assert!(i < j);
            }
        }
    }

    /// A socket connected to exactly the sender (address and port) beats any
    /// fully unconnected socket bound to the same local address.
    ///
    /// (It can still lose to a socket connected to the sender's address only,
    /// with port 0, that is also bound to the receiving device: that scores
    /// 2 + 4 + 4 (+1), against 1 or 2 + 8 (+1). Kani found this when the
    /// property was first written without the "fully".)
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_connected_beats_unconnected() {
        let (net, t, k) = setup();
        let c: usize = kani::any();
        kani::assume(c < N);
        kani::assume(accepts(&t[c], &net, &k));
        kani::assume(t[c].daddr != 0 && t[c].dport != 0);
        let i = udp4_lib_lookup(&net, &t, &k).unwrap();
        if t[i].rcv_saddr == t[c].rcv_saddr {
            assert!(t[i].daddr != 0 || t[i].dport != 0);
        }
    }

    /// In this model the udp4_lib_lookup1() fallback is dead code: whenever
    /// both scored passes miss, it misses too.
    #[kani::proof]
    #[kani::unwind(5)]
    fn proof_fallback_finds_nothing_new() {
        let (net, t, k) = setup();
        if udp4_lib_lookup2(&net, &t, &k, k.daddr).is_none()
            && udp4_lib_lookup2(&net, &t, &k, INADDR_ANY).is_none()
        {
            assert!(udp4_lib_lookup1(&net, &t, &k).is_none());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sk(rcv: u32, port: u16) -> Sock {
        Sock {
            net: 0,
            family: Family::Inet,
            ipv6only: false,
            num: port,
            rcv_saddr: rcv,
            daddr: 0,
            dport: 0,
            bound_dev_if: 0,
            incoming_cpu: -1,
            state: SkState::Close,
        }
    }

    #[test]
    fn prefers_specific_then_connected() {
        let net = UdpNet {
            id: 0,
            l3mdev_accept: false,
            cpu: 0,
        };
        let k = Key {
            saddr: 0x0a000002,
            sport: 4000,
            daddr: 0x0a000001,
            dport: 53,
            dif: 1,
            sdif: 0,
        };
        let mut conn = sk(0x0a000001, 53);
        conn.daddr = 0x0a000002;
        conn.dport = 4000;
        conn.state = SkState::Established;
        let table = [sk(INADDR_ANY, 53), sk(0x0a000001, 53), conn];
        assert_eq!(udp4_lib_lookup(&net, &table, &k), Some(2));
        assert_eq!(udp4_lib_lookup(&net, &table[..2], &k), Some(1));
        assert_eq!(udp4_lib_lookup(&net, &table[..1], &k), Some(0));
        assert_eq!(udp4_lib_lookup(&net, &table, &Key { dport: 54, ..k }), None);
    }
}
