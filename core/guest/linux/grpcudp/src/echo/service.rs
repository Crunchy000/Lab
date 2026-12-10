//! The echo service: what the tests and the example call.

use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::Stream;
use tonic::{Request, Response, Status, Streaming};

use super::echo_server::Echo;
use super::{EchoReply, EchoRequest, StreamRequest};
use crate::ConnInfo;

/// Counts the calls it has answered.
#[derive(Clone, Default)]
pub struct Service {
    pub calls: Arc<AtomicU64>,
}

fn peer<T>(r: &Request<T>) -> String {
    r.extensions().get::<ConnInfo>().map(|c| c.remote.to_string()).unwrap_or_default()
}

async fn answer(r: EchoRequest, seq: u64, peer: String) -> Result<EchoReply, Status> {
    if r.delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(r.delay_ms as u64)).await;
    }
    if r.fail_code != 0 {
        return Err(Status::new(tonic::Code::from_i32(r.fail_code as i32), format!("failed as asked ({})", r.fail_code)));
    }
    Ok(EchoReply { payload: r.payload, seq, peer })
}

type Replies = Pin<Box<dyn Stream<Item = Result<EchoReply, Status>> + Send>>;

#[tonic::async_trait]
impl Echo for Service {
    async fn unary(&self, r: Request<EchoRequest>) -> Result<Response<EchoReply>, Status> {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let p = peer(&r);
        Ok(Response::new(answer(r.into_inner(), n, p).await?))
    }

    type ServerStreamStream = Replies;

    async fn server_stream(&self, r: Request<StreamRequest>) -> Result<Response<Replies>, Status> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let StreamRequest { count, size } = r.into_inner();
        let s = futures_util::stream::iter((0..count as u64).map(move |i| Ok(EchoReply { payload: vec![(i % 251) as u8; size as usize], seq: i, peer: String::new() })));
        Ok(Response::new(Box::pin(s)))
    }

    async fn client_stream(&self, r: Request<Streaming<EchoRequest>>) -> Result<Response<EchoReply>, Status> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let p = peer(&r);
        let mut s = r.into_inner();
        let mut all = Vec::new();
        let mut n = 0;
        while let Some(m) = s.message().await? {
            all.extend_from_slice(&m.payload);
            n += 1;
        }
        Ok(Response::new(EchoReply { payload: all, seq: n, peer: p }))
    }

    type BidiStream = Replies;

    async fn bidi(&self, r: Request<Streaming<EchoRequest>>) -> Result<Response<Replies>, Status> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let p = peer(&r);
        let mut s = r.into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            let mut i = 0;
            loop {
                match s.message().await {
                    Ok(Some(m)) => {
                        let a = answer(m, i, p.clone()).await;
                        i += 1;
                        let failed = a.is_err();
                        if tx.send(a).await.is_err() || failed {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                }
            }
        });
        let s = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) });
        Ok(Response::new(Box::pin(s)))
    }
}
