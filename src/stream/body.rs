//! Zero-buffering upstream body wrapper enforcing immediate revocation cancellation,
//! response byte ceilings, bandwidth pacing, metrics accounting, and permit release on drop.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_core::Stream;
use tokio::time::Sleep;
use tokio_util::sync::WaitForCancellationFutureOwned;

use crate::cache::StreamPermit;
use crate::metrics::MetricsRegistry;

struct BandwidthPacer {
    started_at: Instant,
    limit_bps: u64,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl BandwidthPacer {
    fn new(limit_bps: u64) -> Self {
        Self {
            started_at: Instant::now(),
            limit_bps: limit_bps.max(1),
            sleep: None,
        }
    }

    fn poll_ready(&mut self, bytes_sent: u64, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(sleep) = self.sleep.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => self.sleep = None,
            }
        }
        let target_nanos =
            (u128::from(bytes_sent).saturating_mul(1_000_000_000)) / u128::from(self.limit_bps);
        let elapsed_nanos = self.started_at.elapsed().as_nanos();
        if target_nanos > elapsed_nanos {
            let wait_nanos = (target_nanos - elapsed_nanos).min(u128::from(u64::MAX)) as u64;
            let mut sleep = Box::pin(tokio::time::sleep(Duration::from_nanos(wait_nanos)));
            if sleep.as_mut().poll(cx).is_pending() {
                self.sleep = Some(sleep);
                return Poll::Pending;
            }
        }
        Poll::Ready(())
    }
}

/// Streaming body adapter propagating backpressure, active revocation, byte limits, and metrics.
pub(crate) struct RelayBodyStream<S> {
    upstream: Pin<Box<S>>,
    _permit: StreamPermit,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    metrics: MetricsRegistry,
    bytes_sent: u64,
    max_response_bytes: Option<u64>,
    pacer: Option<BandwidthPacer>,
    terminated: bool,
}

impl<S> RelayBodyStream<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
{
    pub(crate) fn new(
        upstream: S,
        permit: StreamPermit,
        metrics: MetricsRegistry,
        max_response_bytes: Option<u64>,
        rate_limit_bps: Option<u64>,
    ) -> Self {
        let cancelled = Box::pin(permit.cancel_token().clone().cancelled_owned());
        Self {
            upstream: Box::pin(upstream),
            _permit: permit,
            cancelled,
            metrics,
            bytes_sent: 0,
            max_response_bytes,
            pacer: rate_limit_bps.map(BandwidthPacer::new),
            terminated: false,
        }
    }
}

impl<S> Stream for RelayBodyStream<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
{
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.terminated {
            return Poll::Ready(None);
        }

        // Wake and abort immediately when revocation fires, even if upstream is idle.
        if self.cancelled.as_mut().poll(cx).is_ready() {
            self.terminated = true;
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream revoked",
            ))));
        }

        let bytes_sent = self.bytes_sent;
        if let Some(pacer) = self.pacer.as_mut()
            && pacer.poll_ready(bytes_sent, cx).is_pending()
        {
            return Poll::Pending;
        }

        match self.upstream.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.terminated = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(chunk))) => {
                if chunk.is_empty() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let next_total = self.bytes_sent.saturating_add(chunk.len() as u64);
                if let Some(max_bytes) = self.max_response_bytes
                    && next_total > max_bytes
                {
                    self.terminated = true;
                    self.metrics.record_upstream_error("policy");
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "response exceeded max_response_bytes",
                    ))));
                }
                self.bytes_sent = next_total;
                self.metrics.bytes_relayed.inc_by(chunk.len() as u64);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(_))) => {
                self.terminated = true;
                self.metrics.record_upstream_error("body");
                Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream stream terminated",
                ))))
            }
        }
    }
}
