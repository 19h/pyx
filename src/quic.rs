//! Lets `h3` run on `quinn`.
//!
//! Does what the `h3-quinn` crate does for a server, and also tells when a client cancels a
//! request. While a client allows no more data on its connection, `quinn` does not report that
//! to whoever is sending. The request would then wait forever and never be reset, and until
//! that reset, browsers count its data against the connection. Nothing could be sent on that
//! connection any more, not even the headers of other responses.

use bytes::{Buf, Bytes};
use futures_util::{Stream, StreamExt, stream};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::{ConnectionError, ReadError, VarInt, WriteError};
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};

type Streams<T> = Pin<Box<dyn Stream<Item = Result<T, ConnectionError>> + Send + Sync>>;
type Ending = Pin<Box<dyn Future<Output = End> + Send + Sync>>;

/// How the response to a request ended
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum End {
    /// The client has all of it.
    Delivered,
    Cancelled,
    ConnectionLost,
}

/// Repeat `next` on a connection. Keeps its place between polls, so no wakeup gets lost.
fn streams<T, F>(quic: &quinn::Connection, next: impl Fn(quinn::Connection) -> F + Send + Sync + 'static) -> Streams<T>
where
    T: Send + Sync + 'static,
    F: Future<Output = Result<T, ConnectionError>> + Send + Sync + 'static,
{
    let state = (quic.clone(), next);
    Box::pin(stream::unfold(state, |(quic, next)| async move {
        Some((next(quic.clone()).await, (quic, next)))
    }))
}

fn poll_streams<T>(
    streams: &mut Streams<T>,
    cx: &mut Context<'_>,
) -> Poll<Result<T, ConnectionErrorIncoming>> {
    let next = ready!(streams.poll_next_unpin(cx)).expect("never ends");
    Poll::Ready(next.map_err(connection_error))
}

/// The server's side of a QUIC connection
pub struct Connection {
    requests: Streams<(quinn::SendStream, quinn::RecvStream)>,
    incoming: Streams<quinn::RecvStream>,
    opener: Opener,
    ending: Option<Ending>,
}

impl Connection {
    pub fn new(quic: quinn::Connection) -> Self {
        Self {
            requests: streams(&quic, |quic| async move { quic.accept_bi().await }),
            incoming: streams(&quic, |quic| async move { quic.accept_uni().await }),
            opener: Opener::new(quic),
            ending: None,
        }
    }

    /// For the request accepted last: completes when its response ends. Sees that the client
    /// cancels it even while nothing can be sent; dropping the streams then resets them.
    pub fn ending(&mut self) -> Option<Ending> {
        self.ending.take()
    }
}

impl<B: Buf> quic::Connection<B> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<RecvStream, ConnectionErrorIncoming>> {
        poll_streams(&mut self.incoming, cx).map_ok(RecvStream)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream<B>, ConnectionErrorIncoming>> {
        let (send, recv) = ready!(poll_streams(&mut self.requests, cx))?;
        let stopped = send.stopped();
        self.ending = Some(Box::pin(async move {
            match stopped.await {
                Ok(None) => End::Delivered,
                Ok(Some(_)) => End::Cancelled,
                Err(_) => End::ConnectionLost,
            }
        }));
        Poll::Ready(Ok(BidiStream { send: SendStream::new(send), recv: RecvStream(recv) }))
    }

    fn opener(&self) -> Opener {
        Opener::new(self.opener.quic.clone())
    }
}

impl<B: Buf> quic::OpenStreams<B> for Connection {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
        self.opener.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
        self.opener.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        quic::OpenStreams::<B>::close(&mut self.opener, code, reason);
    }
}

/// Opens the server's own streams
pub struct Opener {
    quic: quinn::Connection,
    opening: Streams<quinn::SendStream>,
}

impl Opener {
    fn new(quic: quinn::Connection) -> Self {
        Self { opening: streams(&quic, |quic| async move { quic.open_uni().await }), quic }
    }
}

impl<B: Buf> quic::OpenStreams<B> for Opener {
    type BidiStream = BidiStream<B>;
    type SendStream = SendStream<B>;

    fn poll_open_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
        Poll::Ready(Err(StreamErrorIncoming::Unknown("only clients send requests".into())))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
        poll_streams(&mut self.opening, cx).map(|opened| match opened {
            Ok(stream) => Ok(SendStream::new(stream)),
            Err(connection_error) => {
                Err(StreamErrorIncoming::ConnectionErrorIncoming { connection_error })
            }
        })
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.quic.close(error_code(code.value()), reason);
    }
}

pub struct SendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> SendStream<B> {
    fn new(stream: quinn::SendStream) -> Self {
        Self { stream, writing: None }
    }
}

impl<B: Buf> quic::SendStream<B> for SendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = &mut self.writing {
            while data.has_remaining() {
                let written = Pin::new(&mut self.stream).poll_write(cx, data.chunk());
                data.advance(ready!(written).map_err(|e| match e {
                    WriteError::Stopped(code) => terminated(code),
                    WriteError::ConnectionLost(e) => lost(e),
                    e => StreamErrorIncoming::Unknown(e.into()),
                })?);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            let connection_error =
                ConnectionErrorIncoming::InternalError("data sent before poll_ready".to_string());
            return Err(StreamErrorIncoming::ConnectionErrorIncoming { connection_error });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(self.stream.finish().map_err(|e| StreamErrorIncoming::Unknown(e.into())))
    }

    fn reset(&mut self, code: u64) {
        let _ = self.stream.reset(error_code(code));
    }

    fn send_id(&self) -> StreamId {
        stream_id(self.stream.id())
    }
}

pub struct RecvStream(quinn::RecvStream);

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        // Keeps no state between polls: the stream itself remembers whom to wake.
        let chunk = ready!(pin!(self.0.read_chunk(usize::MAX, true)).poll(cx));
        Poll::Ready(chunk.map(|chunk| chunk.map(|c| c.bytes)).map_err(|e| match e {
            ReadError::Reset(code) => terminated(code),
            ReadError::ConnectionLost(e) => lost(e),
            e => StreamErrorIncoming::Unknown(e.into()),
        }))
    }

    fn stop_sending(&mut self, code: u64) {
        let _ = self.0.stop(error_code(code));
    }

    fn recv_id(&self) -> StreamId {
        stream_id(self.0.id())
    }
}

pub struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B: Buf> quic::BidiStream<B> for BidiStream<B> {
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (SendStream<B>, RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::SendStream<B> for BidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.send.reset(code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.recv.stop_sending(code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

pub fn error_code(code: u64) -> VarInt {
    VarInt::from_u64(code).unwrap_or(VarInt::MAX)
}

fn stream_id(id: quinn::StreamId) -> StreamId {
    u64::from(VarInt::from(id)).try_into().expect("same range")
}

fn terminated(code: VarInt) -> StreamErrorIncoming {
    StreamErrorIncoming::StreamTerminated { error_code: code.into_inner() }
}

fn lost(error: ConnectionError) -> StreamErrorIncoming {
    StreamErrorIncoming::ConnectionErrorIncoming { connection_error: connection_error(error) }
}

fn connection_error(error: ConnectionError) -> ConnectionErrorIncoming {
    match error {
        ConnectionError::ApplicationClosed(close) => {
            ConnectionErrorIncoming::ApplicationClose { error_code: close.error_code.into() }
        }
        ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        error => ConnectionErrorIncoming::Undefined(Arc::new(error)),
    }
}
