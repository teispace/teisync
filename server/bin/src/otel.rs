//! OpenTelemetry trace export (feature `otel`): the server's `tracing` spans, sampled, sent over OTLP/HTTP in
//! batches from a background thread. Spans carry what the logs carry (connection and request ids, operations,
//! routes), never private values.

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::{SpanExporter, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use tracing_subscriber::Layer;
use tracing_subscriber::registry::LookupSpan;

use crate::config::Otel;

/// Exports traces while it lives; [`Exporter::shutdown`] flushes what's left.
pub(crate) struct Exporter(SdkTracerProvider);

impl Exporter {
    /// The exporter and the `tracing` layer that feeds it.
    pub(crate) fn start<S>(
        config: &Otel,
    ) -> Result<(Self, Box<dyn Layer<S> + Send + Sync>), opentelemetry_otlp::ExporterBuildError>
    where
        S: tracing::Subscriber + for<'a> LookupSpan<'a> + Send + Sync,
    {
        let exporter = SpanExporter::builder().with_http().with_endpoint(config.traces_url()).build()?;
        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(config.sample_ratio))))
            .with_resource(Resource::builder().with_service_name(config.service_name.clone()).build())
            .build();
        let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("teisync-server")).boxed();
        Ok((Self(provider), layer))
    }

    /// Sends the spans still queued and stops.
    pub(crate) fn shutdown(self) {
        if let Err(e) = self.0.shutdown() {
            tracing::warn!("OpenTelemetry shutdown: {e}");
        }
    }
}
