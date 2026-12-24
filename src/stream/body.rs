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

/// Streaming body adapter propagating backpressure, active revocation, byte limits,
/// idle read timeouts, and metrics.
pub(crate) struct RelayBodyStream<S> {
    upstream: Pin<Box<S>>,
    _permit: StreamPermit,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
    metrics: MetricsRegistry,
    bytes_sent: u64,
    max_response_bytes: Option<u64>,
    pacer: Option<BandwidthPacer>,
    read_timeout: Duration,
    read_deadline: Option<Pin<Box<Sleep>>>,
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
        read_timeout: Duration,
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
            read_timeout,
            read_deadline: None,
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
            self.read_deadline = None;
            return Poll::Pending;
        }

        match self.upstream.as_mut().poll_next(cx) {
            Poll::Pending => {
                let timeout = self.read_timeout;
                let deadline = self
                    .read_deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if deadline.as_mut().poll(cx).is_ready() {
                    self.terminated = true;
                    self.read_deadline = None;
                    self.metrics.record_upstream_error("timeout");
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream body read timed out",
                    ))));
                }
                Poll::Pending
            }
            Poll::Ready(None) => {
                self.terminated = true;
                self.read_deadline = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(chunk))) => {
                if chunk.is_empty() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.read_deadline = None;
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
                self.read_deadline = None;
                self.metrics.record_upstream_error("body");
                Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream stream terminated",
                ))))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::GrantStore;
    use crate::policy::{DestinationPolicy, GrantLimits, ValidatedGrant};
    use crate::ticket::TicketKind;
    use futures_util::StreamExt;
    use http::HeaderMap;
    use std::sync::Arc;
    use time::OffsetDateTime;
    use url::Url;

    struct IdleAfterChunkStream {
        first: Option<Bytes>,
    }

    impl Stream for IdleAfterChunkStream {
        type Item = Result<Bytes, reqwest::Error>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if let Some(chunk) = self.first.take() {
                Poll::Ready(Some(Ok(chunk)))
            } else {
                Poll::Pending
            }
        }
    }

    fn test_permit(metrics: MetricsRegistry) -> StreamPermit {
        let store = GrantStore::new(16, 4, 4, metrics);
        let grant = Arc::new(ValidatedGrant {
            grant_id: "g-idle".into(),
            session_id: "s-idle".into(),
            kind: TicketKind::Stream,
            revision: 1,
            upstream_url: Url::parse("https://origin.example/video.mkv").expect("url"),
            upstream_headers: HeaderMap::new(),
            content_type: None,
            content_length: None,
            supports_byte_range: true,
            expires_at: OffsetDateTime::now_utc() + time::Duration::seconds(60),
            renewable: false,
            limits: GrantLimits {
                max_concurrent_streams: 4,
                max_response_bytes: None,
                max_bytes_per_second: None,
            },
            destination_policy: DestinationPolicy {
                allow_private_networks: false,
                max_redirects: 0,
                allow_cross_host_redirects: false,
                require_tls: true,
                upstream_timeout: None,
            },
        });
        store.acquire_stream_permit(&grant).expect("permit")
    }

    #[tokio::test]
    async fn idle_read_timeout_fires_after_first_chunk() {
        let metrics = MetricsRegistry::new();
        let permit = test_permit(metrics.clone());
        let mut stream = RelayBodyStream::new(
            IdleAfterChunkStream {
                first: Some(Bytes::from_static(b"hello")),
            },
            permit,
            metrics.clone(),
            None,
            None,
            Duration::from_millis(80),
        );

        let first = stream.next().await.expect("first").expect("ok chunk");
        assert_eq!(first.as_ref(), b"hello");

        let err = stream
            .next()
            .await
            .expect("timeout item")
            .expect_err("timeout error");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            metrics
                .render_openmetrics()
                .contains("suyori_media_relay_upstream_errors_total{reason=\"timeout\"} 1")
        );
    }
}
