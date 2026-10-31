# udp-kani

A Rust port of the core of the Linux IPv4 UDP stack, with
[Kani](https://github.com/model-checking/kani) proofs of its correctness.

Ported from Linux 7.3 (`net/ipv4/udp.c` and the helpers it calls). The code
follows the kernel's structure and names, and every function says which kernel
function it comes from. The kernel's buffer, locking and offload machinery is
replaced by plain data, so what is left is the protocol logic.

## What is ported

| Module | Kernel source | What it does |
| --- | --- | --- |
| `hdr` | `struct udphdr`, `udp_get_len()`, the top of `udp_rcv()` | Read the 8-byte header, check the length field, trim padding |
| `csum` | `do_csum()`, `csum_partial()`, `csum_add()`, `csum_fold()`, `csum_from32to16()`, `csum_tcpudp_nofold()`, `csum_tcpudp_magic()` | Internet checksum and the UDP pseudo-header |
| `lookup` | `compute_score()`, `udp4_lib_lookup2()`, `udp4_lib_lookup1()`, `__udp4_lib_lookup()`, `inet_bound_dev_eq()` | Pick the socket that receives a unicast datagram |
| `rcv` | `udp_rcv()`, `udp4_csum_init()`, `skb_checksum_init_zero_check()`, `__skb_checksum_complete()` | The receive path: validate, check the checksum, look up, deliver / drop / ICMP |
| `send` | `udp_sendmsg()` size check, `udp_send_skb()`, `udp_csum()` | Build the header and software checksum, including the `CSUM_MANGLED_0` rule |

## What is simplified or left out

- **sk_buff**: a byte slice holding the IP payload. `pskb_may_pull()` and
  `pskb_trim_rcsum()` become a length check and a sub-slice.
- **Checksum offload**: the device is assumed to give no help
  (CHECKSUM_NONE). The checksum is verified as soon as the header is accepted.
  The kernel verifies datagrams of up to 76 bytes at that point and defers
  longer ones to just before the ICMP reply or the copy to user space, where a
  bad checksum also drops the datagram, so the outcome is the same.
- **Socket tables**: one slice of sockets in chain order instead of the
  primary, secondary and 4-tuple hash tables. `compute_score()` rejects any
  socket whose port or address does not match, so scanning everything returns
  the same socket. RCU, locking and reference counting are gone.
- **Not modeled**: SO_REUSEPORT groups (`inet_lookup_reuseport()` is a stub
  that returns NULL), the 4-tuple hash fast path (`udp4_lib_lookup4()`), BPF
  `sk_lookup` and `inet_steal_sock()`, IPsec policy checks, multicast and
  broadcast delivery (`__udp4_lib_mcast_deliver()`), queueing to the socket,
  GRO/GSO, corking, hardware checksum on send, and IPv6.
- **Byte order**: the kernel has big- and little-endian branches that give the
  same bytes on the wire. The port follows the big-endian ones.
- **Send size limit**: the kernel leaves "datagram longer than 65535 bytes" to
  the IP layer. With no IP layer here, `udp_send_skb()` checks it itself.

## Proofs

Run with `cargo kani` (Kani 0.68). Unit tests run with `cargo test`.

**Status: all 20 harnesses pass.** Most take seconds. The slow ones are the
end-to-end checksum proofs: `proof_bitflip_in_ports_or_payload_detected`
(about 12 minutes), `proof_send_then_receive` (about 8), `proof_udp_rcv`
(about 3). Run one with `cargo kani --exact --harness <name>`.

Buffers are symbolic: every byte value and every length up to the bound is
covered. Socket tables have 2 or 3 sockets with every field symbolic.

| Harness | Property | Bound |
| --- | --- | --- |
| `hdr::proof_validate_len` | Never reads out of bounds. Accepts exactly when 8 ≤ length field ≤ bytes received, and returns exactly `length` bytes | inputs ≤ 24 bytes |
| `hdr::proof_header_roundtrip` | Writing then reading a header gives it back | all headers |
| `csum::proof_csum_fold_is_rfc1071` | `csum_fold()` equals "fold carries, then complement" | all 32-bit values |
| `csum::proof_csum_add_is_ones_complement` | `csum_add()` is one's-complement addition | all pairs |
| `csum::proof_csum_partial_is_rfc1071` | `csum_partial()` gives the RFC 1071 checksum, odd lengths included | buffers ≤ 16 bytes |
| `csum::proof_csum_partial_accumulates` | Starting from a non-zero sum adds it correctly | buffers ≤ 8 bytes |
| `csum::proof_pseudo_header_is_rfc768` | `csum_tcpudp_nofold()` sums exactly the RFC 768 pseudo-header | all addresses and lengths |
| `lookup::proof_lookup_sound` | A packet only goes to a socket that accepts it: right port and namespace, bound to the destination or INADDR_ANY, matching connected peer, allowed on the device | 3 sockets |
| `lookup::proof_lookup_complete` | If any socket accepts the packet, one is found | 3 sockets |
| `lookup::proof_specific_address_beats_wildcard` | A socket bound to the exact address beats any INADDR_ANY socket | 3 sockets |
| `lookup::proof_lookup_picks_best_score` | The winner has the top score among sockets on the same address, and wins ties by coming first | 3 sockets |
| `lookup::proof_connected_beats_unconnected` | A socket connected to the sender beats any fully unconnected socket | 3 sockets |
| `lookup::proof_fallback_finds_nothing_new` | The `udp4_lib_lookup1()` fallback never finds a socket the main passes missed | 3 sockets |
| `send::proof_send_header_fields` | Ports and length are written correctly, the check field is never 0 with checksums on and always 0 with SO_NO_CHECK, the payload is untouched | datagrams ≤ 20 bytes |
| `rcv::proof_udp_rcv` | Full receive path never panics. Delivery only with valid length, valid or absent checksum, an accepting socket, and the exact payload slice. Checksum drops only when RFC 768 fails. Port unreachable only when no socket accepts | inputs ≤ 16 bytes, 2 sockets |
| `rcv::proof_send_then_receive` | A datagram built by `udp_send_skb()` reaches an accepting socket with the same ports and payload | datagrams ≤ 16 bytes |
| `rcv::proof_bitflip_in_ports_or_payload_detected` | Any single flipped bit in the ports or payload is dropped as a checksum error | datagrams ≤ 16 bytes |
| `rcv::proof_bitflip_in_addresses_detected` | Any single flipped bit in either IP address is caught | datagrams ≤ 16 bytes |
| `rcv::proof_bitflip_in_check_field` | A flipped bit in the check field is caught unless it makes the field 0 | datagrams ≤ 16 bytes |
| `rcv::proof_bitflip_in_length_field` | A flipped bit in the length field that grows it is always dropped; one that is accepted only truncates the payload | datagrams ≤ 16 bytes |

### Things Kani found

Two first drafts of properties were false, and Kani produced the
counterexamples. Both are how the kernel behaves, not bugs in the port.

1. **A single flipped bit in the length field can get through.** Shrinking the
   length removes trailing payload words from the checksum, and they can
   cancel the change. A 10-byte datagram with payload `ff fb` whose length is
   flipped from 10 to 8 passes the checksum and is delivered empty. The proof
   now shows the weaker property that holds: such a datagram is only ever
   truncated, never corrupted. The `length_flip_truncates` unit test replays
   the example.
2. **A fully connected socket does not always win.** A socket connected to
   the sender's address with port 0 and bound to the receiving device scores
   2 + 4 + 4 (+1), which beats a socket connected to the full address and port
   at 2 + 8 (+1) or 1 + 8 (+1). The proof now shows that a connected socket
   always beats a fully unconnected one.

### Limits of the proofs

Kani proofs are bounded: they cover every input up to the sizes in the table,
not every possible size. The checksum loop does the same work for every word,
so small bounds are a good guide, but they are not a proof for 64 KB
datagrams. The proofs also only cover this model. They say nothing about the
parts listed above as left out.
