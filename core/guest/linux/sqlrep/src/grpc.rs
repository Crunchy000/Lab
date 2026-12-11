//! `transport=grpc`: the node messages as a gRPC service over UDP
//! (`../grpcudp`: tonic over HTTP/3 over QUIC, in the app), in place of the
//! framed TCP of `proto.rs`. The node logic is the same; only how a `Msg`
//! travels differs.
//!
//! A link is one `Replicate` call (`proto/replica.proto`), a stream each
//! way: QUIC keeps each in order, so the primary still sends the next
//! append without waiting for the answer to the last. A snapshot goes as
//! pieces on the same stream, so that the appends after it arrive after it.
//!
//! Every node has a certificate. A primary pins the certificate of the
//! replica it calls; a replica takes calls only from the other nodes'
//! certificates, and only messages that name their sender as the node the
//! certificate belongs to. So nothing outside the cluster can append, and
//! everything between nodes is encrypted (TLS 1.3, part of QUIC).
//!
//! QUIC runs on a thread of its own (`grpcudp::blocking::Runtime`); what it
//! has for the node's `poll` loop lands in an `Inbox`, whose fd the loop
//! polls.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::Stream;
use grpcudp::blocking::{Inbox, Runtime};
use grpcudp::tonic::{self, Request, Response, Status, Streaming};
use grpcudp::{Channel, ClientAuth, ConnInfo, Identity, Router, Server, Trust};
use tokio::sync::mpsc;

use crate::proto::{Batch, Msg, MAX_MSG};

pub mod pb {
    grpcudp::tonic::include_proto!("sqlrep.v1");
}

/// A snapshot travels in pieces of this size.
const CHUNK: usize = 256 << 10;

/// What the QUIC thread has for the node's loop.
pub enum Ev {
    /// The link to peer `peer` is connected and its certificate checked.
    Up { peer: usize, gen: u64 },
    /// The link ended (never connected, lost, or closed by the replica).
    Down { peer: usize, gen: u64, why: String },
    /// A replica's answer, on the link to it.
    Reply { peer: usize, gen: u64, msg: Msg },
    /// A primary's message; the answer goes back on its link by `reply`.
    In { msg: Msg, reply: ReplyTx },
}

pub struct ReplyTx(mpsc::UnboundedSender<Result<pb::Reply, Status>>);

impl ReplyTx {
    pub fn send(&self, m: &Msg) {
        if let Some(r) = reply_to_pb(m) {
            let _ = self.0.send(Ok(r));
        }
    }
}

/// The primary's end of a link to one replica. Dropping it ends the call.
pub struct Link {
    pub gen: u64,
    tx: mpsc::UnboundedSender<pb::ToReplica>,
    task: tokio::task::JoinHandle<()>,
}

impl Link {
    pub fn send(&self, m: pb::ToReplica) {
        let _ = self.tx.send(m);
    }

    /// A message of `proto.rs`, as this transport sends it (a snapshot in
    /// pieces).
    pub fn send_msg(&self, m: &Msg) {
        match m {
            Msg::Append { term, leader, seq, prev_lsn, prev_term, prev_chain, commit, lease, out, batches } => {
                let bs: Vec<&Batch> = batches.iter().collect();
                self.send(append(*term, *leader, *seq, (*prev_lsn, *prev_term), prev_chain, *commit, *lease, *out, &bs));
            }
            Msg::Snapshot { term, leader, seq, lsn, lsn_term, chain, data } => {
                let mut at = 0;
                loop {
                    let end = (at + CHUNK).min(data.len());
                    let last = end == data.len();
                    self.send(pb::ToReplica {
                        m: Some(pb::to_replica::M::Snapshot(pb::SnapshotChunk {
                            term: *term,
                            leader: *leader as u32,
                            seq: *seq,
                            lsn: *lsn,
                            lsn_term: *lsn_term,
                            chain: chain.to_vec(),
                            size: data.len() as u64,
                            data: data[at..end].to_vec(),
                            last,
                        })),
                    });
                    if last {
                        break;
                    }
                    at = end;
                }
            }
            Msg::Ack { .. } | Msg::Nack { .. } => {}
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An `Append` from borrowed batches (the primary's ring).
#[allow(clippy::too_many_arguments)]
pub fn append(term: u64, leader: u8, seq: u64, prev: (u64, u64), prev_chain: &[u8; 32], commit: u64, lease: u64, out: u64, batches: &[&Batch]) -> pb::ToReplica {
    pb::ToReplica {
        m: Some(pb::to_replica::M::Append(pb::Append {
            term,
            leader: leader as u32,
            seq,
            prev_lsn: prev.0,
            prev_term: prev.1,
            prev_chain: prev_chain.to_vec(),
            commit,
            lease,
            out,
            batches: batches.iter().map(|b| pb::Batch { lsn: b.lsn, term: b.term, frames: b.frames.clone() }).collect(),
        })),
    }
}

fn chain_of(b: &[u8]) -> Result<[u8; 32], Status> {
    if b.is_empty() {
        return Ok([0; 32]);
    }
    b.try_into().map_err(|_| Status::invalid_argument("a chain hash is 32 bytes"))
}

fn node_id(v: u32) -> Result<u8, Status> {
    u8::try_from(v).map_err(|_| Status::invalid_argument("a node id is below 256"))
}

fn reply_to_pb(m: &Msg) -> Option<pb::Reply> {
    Some(match m {
        Msg::Ack { term, from, seq, lsn, chain, settled } => {
            pb::Reply { term: *term, from: *from as u32, seq: *seq, r: Some(pb::reply::R::Ack(pb::Ack { lsn: *lsn, chain: chain.to_vec(), settled: *settled })) }
        }
        Msg::Nack { term, from, seq, last_lsn, last_term, diverged } => pb::Reply {
            term: *term,
            from: *from as u32,
            seq: *seq,
            r: Some(pb::reply::R::Nack(pb::Nack { last_lsn: *last_lsn, last_term: *last_term, diverged: *diverged })),
        },
        _ => return None,
    })
}

fn reply_from_pb(r: pb::Reply) -> Result<Msg, Status> {
    let from = node_id(r.from)?;
    Ok(match r.r {
        Some(pb::reply::R::Ack(a)) => Msg::Ack { term: r.term, from, seq: r.seq, lsn: a.lsn, chain: chain_of(&a.chain)?, settled: a.settled },
        Some(pb::reply::R::Nack(n)) => Msg::Nack { term: r.term, from, seq: r.seq, last_lsn: n.last_lsn, last_term: n.last_term, diverged: n.diverged },
        None => return Err(Status::invalid_argument("a reply with neither an ack nor a nack")),
    })
}

/// The transport of one node: its certificate, the others', the server the
/// primary's calls arrive at, and the thread QUIC runs on.
pub struct Transport {
    rt: Runtime,
    pub inbox: Inbox<Ev>,
    identity: Identity,
    /// Each other node's certificate, by its id.
    certs: Vec<(u8, Vec<u8>)>,
    quic: grpcudp::Transport,
    gen: u64,
}

fn cert_path(dir: &str, id: u8) -> String {
    format!("{dir}/{id}.cert")
}

fn key_path(dir: &str, id: u8) -> String {
    format!("{dir}/{id}.key")
}

/// `sqlrep certs dir=DIR ids=0,1,2`: a self-signed certificate and key for
/// each node (`DIR/<id>.cert`, `DIR/<id>.key`, DER). A node needs every
/// certificate and its own key only.
pub fn make_certs(dir: &str, ids: &[u8]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    for &id in ids {
        let name = format!("sqlrep-{id}");
        let i = Identity::self_signed(&[&name]).map_err(|e| e.to_string())?;
        std::fs::write(cert_path(dir, id), i.cert_der()).map_err(|e| e.to_string())?;
        let k = key_path(dir, id);
        std::fs::write(&k, i.key_der()).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

impl Transport {
    /// Load this node's certificate and key and its peers' certificates
    /// from `tls` and start serving `Replicate` on UDP `port`.
    pub fn start(id: u8, peers: &[u8], tls: &str, port: u16, hb: Duration) -> Result<Transport, String> {
        let identity = Identity::load(&cert_path(tls, id), &key_path(tls, id)).map_err(|e| format!("{}: {e}", cert_path(tls, id)))?;
        let mut certs = Vec::new();
        for &p in peers {
            let path = cert_path(tls, p);
            certs.push((p, std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?));
        }
        // A node that has gone is noticed by its silence alone (UDP has no
        // connection reset, and a restarted node cannot end the connections
        // of the one before it): ten heartbeats, and at least a second. The
        // QUIC thread answers while the node's loop is busy (an fsync, a
        // snapshot), so a slow node is not taken for a dead one.
        let quiet = (hb * 10).clamp(Duration::from_secs(1), Duration::from_secs(30));
        let quic = grpcudp::Transport { idle_timeout: quiet, keep_alive: Some(quiet / 4), stream_window: 4 << 20, conn_window: 16 << 20, ..Default::default() };
        let rt = Runtime::new().map_err(|e| format!("runtime: {e}"))?;
        let inbox = Inbox::new().map_err(|e| format!("eventfd: {e}"))?;
        let svc = Svc { inbox: inbox.clone(), certs: Arc::new(certs.clone()) };
        let builder = Server::builder(identity.clone()).client_auth(ClientAuth::Pinned(certs.iter().map(|c| c.1.clone()).collect())).transport(quic.clone());
        let addr = SocketAddr::from(([0, 0, 0, 0], port));
        let server = rt.block_on(async move { builder.bind(addr) }).map_err(|e| format!("listen on UDP {port}: {e}"))?;
        let router = Router::new().add_service(pb::replica_server::ReplicaServer::new(svc).max_decoding_message_size(MAX_MSG).max_encoding_message_size(MAX_MSG));
        rt.spawn(async move {
            if let Err(e) = server.serve(router).await {
                eprintln!("sqlrep {id}: the gRPC server stopped: {e}");
            }
        });
        Ok(Transport { rt, inbox, identity, certs, quic, gen: 0 })
    }

    /// Start a link to the replica `id` at `addr` (peer number `peer`):
    /// `Up` or `Down` follows in the inbox.
    pub fn connect(&mut self, peer: usize, id: u8, addr: SocketAddr) -> Link {
        self.gen += 1;
        let gen = self.gen;
        let (tx, mut rx) = mpsc::unbounded_channel::<pb::ToReplica>();
        let inbox = self.inbox.clone();
        let cert = self.certs.iter().find(|c| c.0 == id).map(|c| c.1.clone()).unwrap_or_default();
        let builder = Channel::builder(Trust::Pinned(vec![cert])).identity(self.identity.clone()).transport(self.quic.clone()).connect_timeout(Duration::from_secs(2));
        let task = self.rt.handle().spawn(async move {
            let down = |why: String| inbox.push(Ev::Down { peer, gen, why });
            let ch = match builder.connect(addr).await {
                Ok(c) => c,
                Err(e) => return down(e.to_string()),
            };
            inbox.push(Ev::Up { peer, gen });
            let mut client = pb::replica_client::ReplicaClient::new(ch).max_decoding_message_size(MAX_MSG).max_encoding_message_size(MAX_MSG);
            let reqs = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
            let mut replies = match client.replicate(reqs).await {
                Ok(r) => r.into_inner(),
                Err(s) => return down(s.to_string()),
            };
            loop {
                match replies.message().await {
                    Ok(Some(r)) => match reply_from_pb(r) {
                        Ok(msg) => inbox.push(Ev::Reply { peer, gen, msg }),
                        Err(s) => return down(s.to_string()),
                    },
                    Ok(None) => return down("the replica closed the call".into()),
                    Err(s) => return down(s.to_string()),
                }
            }
        });
        Link { gen, tx, task }
    }
}

struct Svc {
    inbox: Inbox<Ev>,
    certs: Arc<Vec<(u8, Vec<u8>)>>,
}

type Replies = Pin<Box<dyn Stream<Item = Result<pb::Reply, Status>> + Send>>;

#[tonic::async_trait]
impl pb::replica_server::Replica for Svc {
    type ReplicateStream = Replies;

    async fn replicate(&self, req: Request<Streaming<pb::ToReplica>>) -> Result<Response<Replies>, Status> {
        // The caller's certificate was checked against the pinned ones in
        // the handshake; which node's it is says who may be named as sender.
        let cert = req.extensions().get::<ConnInfo>().and_then(|c| c.peer_cert.clone());
        let caller = cert.and_then(|c| self.certs.iter().find(|k| k.1 == *c).map(|k| k.0)).ok_or_else(|| Status::unauthenticated("not a node of this cluster"))?;
        let mut inp = req.into_inner();
        let (tx, mut rx) = mpsc::unbounded_channel::<Result<pb::Reply, Status>>();
        let inbox = self.inbox.clone();
        tokio::spawn(async move {
            let mut snap: Vec<u8> = Vec::new();
            loop {
                let m = match inp.message().await {
                    Ok(Some(m)) => m,
                    _ => return,
                };
                let msg = match m.m {
                    Some(pb::to_replica::M::Append(a)) => (|| {
                        Ok(Msg::Append {
                            term: a.term,
                            leader: node_id(a.leader)?,
                            seq: a.seq,
                            prev_lsn: a.prev_lsn,
                            prev_term: a.prev_term,
                            prev_chain: chain_of(&a.prev_chain)?,
                            commit: a.commit,
                            lease: a.lease,
                            out: a.out,
                            batches: a.batches.into_iter().map(|b| Batch { lsn: b.lsn, term: b.term, frames: b.frames }).collect(),
                        })
                    })(),
                    Some(pb::to_replica::M::Snapshot(c)) => {
                        if c.size > MAX_MSG as u64 || snap.len() + c.data.len() > c.size as usize {
                            Err(Status::invalid_argument("a snapshot longer than it said"))
                        } else {
                            snap.extend_from_slice(&c.data);
                            if !c.last {
                                continue;
                            }
                            let data = std::mem::take(&mut snap);
                            if data.len() as u64 != c.size {
                                Err(Status::invalid_argument("a snapshot shorter than it said"))
                            } else {
                                (|| Ok(Msg::Snapshot { term: c.term, leader: node_id(c.leader)?, seq: c.seq, lsn: c.lsn, lsn_term: c.lsn_term, chain: chain_of(&c.chain)?, data }))()
                            }
                        }
                    }
                    None => Err(Status::invalid_argument("an empty message")),
                };
                let msg = msg.and_then(|m| match &m {
                    Msg::Append { leader, .. } | Msg::Snapshot { leader, .. } if *leader != caller => {
                        Err(Status::permission_denied(format!("node {caller}'s certificate, sending as node {leader}")))
                    }
                    _ => Ok(m),
                });
                match msg {
                    Ok(msg) => inbox.push(Ev::In { msg, reply: ReplyTx(tx.clone()) }),
                    Err(s) => {
                        let _ = tx.send(Err(s));
                        return;
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)))))
    }
}
