use super::*;

use crate::socket::tcp::Socket;

/// Lab patch: a hash of a segment's 4-tuple, as seen from our side (FNV-1a).
fn tcp_key(ip_repr: &IpRepr, tcp_repr: &TcpRepr) -> usize {
    use core::hash::{Hash, Hasher};
    struct Fnv(u64);
    impl Hasher for Fnv {
        fn finish(&self) -> u64 {
            self.0
        }
        fn write(&mut self, bytes: &[u8]) {
            for &x in bytes {
                self.0 = (self.0 ^ x as u64).wrapping_mul(0x100_0000_01b3);
            }
        }
    }
    let mut h = Fnv(0xcbf2_9ce4_8422_2325);
    ip_repr.src_addr().hash(&mut h);
    tcp_repr.src_port.hash(&mut h);
    tcp_repr.dst_port.hash(&mut h);
    h.finish() as usize
}

impl InterfaceInner {
    pub(crate) fn process_tcp<'frame>(
        &mut self,
        sockets: &mut SocketSet,
        handled_by_raw_socket: bool,
        ip_repr: IpRepr,
        ip_payload: &'frame [u8],
    ) -> Option<Packet<'frame>> {
        let (src_addr, dst_addr) = (ip_repr.src_addr(), ip_repr.dst_addr());

        // Per RFC 1122 §3.2.1.3, the unspecified address must never appear as a source
        // or destination in any IP datagram. Drop such TCP segments early to avoid
        // creating sockets with unspecified peers (which would later panic on egress).
        // This is not done at the iface level because it might be useful with
        // UDP or raw sockets, but it's definitely not useful for TCP.
        if src_addr.is_unspecified() || dst_addr.is_unspecified() {
            return None;
        }

        let tcp_packet = check!(TcpPacket::new_checked(ip_payload));
        let tcp_repr = check!(TcpRepr::parse(
            &tcp_packet,
            &src_addr,
            &dst_addr,
            &self.caps.checksum
        ));

        // Lab patch: the socket this tuple last went to, if it still takes
        // it; else the first that does, in order, as before (and remembered).
        let key = tcp_key(&ip_repr, &tcp_repr);
        let accepts = |inner: &mut InterfaceInner, sockets: &SocketSet, i: usize| {
            sockets
                .item_at(i)
                .and_then(|item| Socket::downcast(&item.socket))
                .is_some_and(|s| s.accepts(inner, &ip_repr, &tcp_repr))
        };
        let found = match sockets.tcp_hint(key) {
            Some(i) if accepts(self, sockets, i) => Some(i),
            _ => {
                let mut hit = None;
                for i in sockets.indices() {
                    if accepts(self, sockets, i) {
                        hit = Some(i);
                        break;
                    }
                }
                if let Some(i) = hit {
                    sockets.set_tcp_hint(key, i);
                }
                hit
            }
        };
        if let Some(item) = found.and_then(|i| sockets.item_at_mut(i)) {
            item.meta.quiet_until = None;
            if let Some(tcp_socket) = Socket::downcast_mut(&mut item.socket) {
                return tcp_socket
                    .process(self, &ip_repr, &tcp_repr)
                    .map(|(ip, tcp)| Packet::new(ip, IpPayload::Tcp(tcp)));
            }
        }

        if tcp_repr.control == TcpControl::Rst
            || ip_repr.dst_addr().is_unspecified()
            || ip_repr.src_addr().is_unspecified()
            || handled_by_raw_socket
        {
            // Never reply to a TCP RST packet with another TCP RST packet.
            // Never send a TCP RST packet with unspecified addresses.
            // Never send a TCP RST when packet has been handled by raw socket.
            None
        } else {
            // The packet wasn't handled by a socket, send a TCP RST packet.
            let (ip, tcp) = tcp::Socket::rst_reply(&ip_repr, &tcp_repr);
            Some(Packet::new(ip, IpPayload::Tcp(tcp)))
        }
    }
}
