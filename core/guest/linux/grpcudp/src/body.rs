//! The receiving half of a call's stream as an HTTP body: DATA frames,
//! then the trailers (where gRPC puts its status).

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use http::HeaderMap;
use http_body::Frame;

pub(crate) trait Recv: Send + 'static {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, h3::error::StreamError>>;
    fn poll_trailers(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<HeaderMap>, h3::error::StreamError>>;
}

fn bytes(r: Poll<Result<Option<impl Buf>, h3::error::StreamError>>) -> Poll<Result<Option<Bytes>, h3::error::StreamError>> {
    r.map(|r| r.map(|o| o.map(|mut b| b.copy_to_bytes(b.remaining()))))
}

impl Recv for h3::server::RequestStream<h3_quinn::RecvStream, Bytes> {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, h3::error::StreamError>> {
        bytes(self.poll_recv_data(cx))
    }
    fn poll_trailers(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<HeaderMap>, h3::error::StreamError>> {
        self.poll_recv_trailers(cx)
    }
}

impl Recv for h3::client::RequestStream<h3_quinn::RecvStream, Bytes> {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, h3::error::StreamError>> {
        bytes(self.poll_recv_data(cx))
    }
    fn poll_trailers(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<HeaderMap>, h3::error::StreamError>> {
        self.poll_recv_trailers(cx)
    }
}

enum State {
    Data,
    Trailers,
    Done,
}

/// A request body on the server, or a response body on the client.
pub struct RecvBody {
    inner: Box<dyn Recv>,
    state: State,
}

impl RecvBody {
    pub(crate) fn new(inner: impl Recv) -> Self {
        RecvBody { inner: Box::new(inner), state: State::Data }
    }
}

pub(crate) fn status_of(e: h3::error::StreamError) -> tonic::Status {
    use h3::error::StreamError as E;
    match &e {
        E::RemoteTerminate { code, .. } if *code == h3::error::Code::H3_REQUEST_CANCELLED => tonic::Status::cancelled(format!("stream: {e}")),
        _ => tonic::Status::unavailable(format!("stream: {e}")),
    }
}

impl http_body::Body for RecvBody {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, tonic::Status>>> {
        let this = &mut *self;
        loop {
            match this.state {
                State::Data => match this.inner.poll_data(cx) {
                    Poll::Ready(Ok(Some(b))) => {
                        if b.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(Frame::data(b))));
                    }
                    Poll::Ready(Ok(None)) => this.state = State::Trailers,
                    Poll::Ready(Err(e)) => {
                        this.state = State::Done;
                        return Poll::Ready(Some(Err(status_of(e))));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                State::Trailers => {
                    return match this.inner.poll_trailers(cx) {
                        Poll::Ready(Ok(Some(h))) => {
                            this.state = State::Done;
                            Poll::Ready(Some(Ok(Frame::trailers(h))))
                        }
                        Poll::Ready(Ok(None)) => {
                            this.state = State::Done;
                            Poll::Ready(None)
                        }
                        Poll::Ready(Err(e)) => {
                            this.state = State::Done;
                            Poll::Ready(Some(Err(status_of(e))))
                        }
                        Poll::Pending => Poll::Pending,
                    }
                }
                State::Done => return Poll::Ready(None),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.state, State::Done)
    }
}
