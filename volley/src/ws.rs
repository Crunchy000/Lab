//! WebSocket links (tokio-tungstenite over volley's TCP or TLS stream).
//! Stats: the handshake is recorded as "WS connect <name>", and each
//! `request()` round trip (send, then the next message) as "WS <name>".
//! Messages sent and received are counted.

use crate::engine::Ctx;
use crate::proto::Io;
use futures_util::{SinkExt, StreamExt};
use std::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

pub enum Msg {
    Text(String),
    Binary(Vec<u8>),
}

pub struct Ws {
    s: WebSocketStream<Io>,
    rt_id: usize,
}

fn to_message(m: Msg) -> Message {
    match m {
        Msg::Text(t) => Message::text(t),
        Msg::Binary(b) => Message::binary(b),
    }
}

impl Ws {
    pub async fn connect(ctx: &Ctx, path: &str, headers: &[(String, String)], name: &str) -> Result<Ws, String> {
        let d = &ctx.dialer;
        let connect_id = ctx.name_id(&format!("WS connect {name}"));
        let rt_id = ctx.name_id(&format!("WS {name}"));
        let fail = |e: String| {
            ctx.stats.borrow_mut().error(Some(connect_id), format!("websocket: {e}"));
            e
        };
        let t0 = Instant::now();
        let url = format!("{}://{}{}", if d.https { "wss" } else { "ws" }, d.authority, path);
        let mut req = url.into_client_request().map_err(|e| fail(e.to_string()))?;
        for (k, v) in headers {
            let k = http::HeaderName::from_bytes(k.as_bytes()).map_err(|e| fail(e.to_string()))?;
            let v = http::HeaderValue::from_str(v).map_err(|e| fail(e.to_string()))?;
            req.headers_mut().insert(k, v);
        }
        let work = async {
            let io = d.stream(true).await.map_err(|e| e.to_string())?;
            let (s, resp) = tokio_tungstenite::client_async(req, io).await.map_err(|e| e.to_string())?;
            Ok::<_, String>((s, resp.status().as_u16()))
        };
        let (s, status) = match tokio::time::timeout(ctx.timeout, work).await {
            Ok(Ok(x)) => x,
            Ok(Err(e)) => return Err(fail(e)),
            Err(_) => return Err(fail("timeout".into())),
        };
        ctx.stats.borrow_mut().record(connect_id, t0.elapsed().as_micros() as u64, status, 0, false);
        Ok(Ws { s, rt_id })
    }

    pub async fn send(&mut self, ctx: &Ctx, m: Msg) -> Result<(), String> {
        let n = match &m {
            Msg::Text(t) => t.len(),
            Msg::Binary(b) => b.len(),
        };
        self.s.send(to_message(m)).await.map_err(|e| e.to_string())?;
        let mut st = ctx.stats.borrow_mut();
        st.ws_sent += 1;
        let _ = n;
        Ok(())
    }

    /// The next text or binary message; None once the socket is closed.
    pub async fn recv(&mut self, ctx: &Ctx) -> Result<Option<Msg>, String> {
        loop {
            let m = match tokio::time::timeout(ctx.timeout, self.s.next()).await {
                Err(_) => return Err("timeout".into()),
                Ok(None) => return Ok(None),
                Ok(Some(Err(e))) => return Err(e.to_string()),
                Ok(Some(Ok(m))) => m,
            };
            let out = match m {
                Message::Text(t) => Msg::Text(t.as_str().to_string()),
                Message::Binary(b) => Msg::Binary(b.to_vec()),
                Message::Close(_) => return Ok(None),
                _ => continue, // ping, pong: tungstenite answers pings itself
            };
            let mut st = ctx.stats.borrow_mut();
            st.ws_received += 1;
            st.bytes += match &out {
                Msg::Text(t) => t.len(),
                Msg::Binary(b) => b.len(),
            } as u64;
            return Ok(Some(out));
        }
    }

    /// Send, then wait for the next message: recorded as one round trip.
    pub async fn request(&mut self, ctx: &Ctx, m: Msg) -> Result<Option<Msg>, String> {
        let t0 = Instant::now();
        let r = async {
            self.send(ctx, m).await?;
            self.recv(ctx).await
        }
        .await;
        match &r {
            Ok(Some(_)) => ctx.stats.borrow_mut().record_msg(self.rt_id, t0.elapsed().as_micros() as u64, false),
            Ok(None) => ctx.stats.borrow_mut().error(Some(self.rt_id), "websocket: closed".into()),
            Err(e) => ctx.stats.borrow_mut().error(Some(self.rt_id), format!("websocket: {e}")),
        }
        r
    }

    pub async fn close(&mut self) {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), self.s.close(None)).await;
    }
}
