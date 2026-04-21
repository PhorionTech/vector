#![allow(missing_docs)]
use std::path::{Path, PathBuf};

#[cfg(feature = "aws-config")]
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
#[cfg(feature = "aws-config")]
use aws_config::BehaviorVersion;
#[cfg(feature = "aws-config")]
use aws_credential_types::{Credentials, provider::ProvideCredentials};
#[cfg(feature = "aws-config")]
use aws_sigv4::{
    http_request::{SignableBody, SignableRequest, SignatureLocation, SigningSettings},
    sign::v4,
};
#[cfg(feature = "aws-config")]
use aws_smithy_runtime_api::client::identity::Identity;
#[cfg(feature = "aws-config")]
use bytes::Bytes;
#[cfg(feature = "aws-config")]
use http::{Method, Request, header::HOST};
use rdkafka::{
    ClientConfig, ClientContext, Statistics,
    client::OAuthToken,
    consumer::ConsumerContext,
    producer::ProducerContext,
};
use snafu::Snafu;
use tracing::Span;
use vector_lib::{configurable::configurable_component, sensitive_string::SensitiveString};

#[cfg(feature = "aws-config")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    internal_events::KafkaStatisticsReceived,
    tls::{PEM_START_MARKER, TlsEnableableConfig},
};

#[derive(Debug, Snafu)]
enum KafkaError {
    #[snafu(display("invalid path: {:?}", path))]
    InvalidPath { path: PathBuf },
}

/// Supported compression types for Kafka.
#[configurable_component]
#[derive(Clone, Copy, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum KafkaCompression {
    /// No compression.
    #[default]
    None,

    /// Gzip.
    Gzip,

    /// Snappy.
    Snappy,

    /// LZ4.
    Lz4,

    /// Zstandard.
    Zstd,
}

/// Kafka authentication configuration.
#[configurable_component]
#[derive(Clone, Debug, Default)]
pub struct KafkaAuthConfig {
    #[configurable(derived)]
    pub(crate) auth: Option<KafkaAuthStrategyConfig>,

    #[configurable(derived)]
    pub(crate) sasl: Option<KafkaSaslConfig>,

    #[configurable(derived)]
    #[configurable(metadata(docs::advanced))]
    pub(crate) tls: Option<TlsEnableableConfig>,
}

/// Kafka authentication strategy.
#[configurable_component]
#[derive(Clone, Debug)]
#[configurable(metadata(docs::enum_tag_description = "The authentication strategy to use."))]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum KafkaAuthStrategyConfig {
    /// Authenticate against AWS MSK IAM using SASL/OAUTHBEARER.
    Aws {
        /// AWS region for the target MSK cluster.
        #[configurable(metadata(docs::examples = "us-east-1"))]
        region: String,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct KafkaOauthConfig {
    pub(crate) region: String,
}

/// Configuration for SASL authentication when interacting with Kafka.
#[configurable_component]
#[derive(Clone, Debug, Default)]
pub struct KafkaSaslConfig {
    /// Enables SASL authentication.
    ///
    /// Only `PLAIN`- and `SCRAM`-based mechanisms are supported when configuring SASL authentication using `sasl.*`. For
    /// other mechanisms, `librdkafka_options.*` must be used directly to configure other `librdkafka`-specific values.
    /// If using `sasl.kerberos.*` as an example, where `*` is `service.name`, `principal`, `kinit.md`, etc., then
    /// `librdkafka_options.*` as a result becomes `librdkafka_options.sasl.kerberos.service.name`,
    /// `librdkafka_options.sasl.kerberos.principal`, etc.
    ///
    /// See the [librdkafka documentation](https://github.com/edenhill/librdkafka/blob/master/CONFIGURATION.md) for details.
    ///
    /// SASL authentication is not supported on Windows.
    pub(crate) enabled: Option<bool>,

    /// The SASL username.
    #[configurable(metadata(docs::examples = "username"))]
    pub(crate) username: Option<String>,

    /// The SASL password.
    #[configurable(metadata(docs::examples = "password"))]
    pub(crate) password: Option<SensitiveString>,

    /// The SASL mechanism to use.
    #[configurable(metadata(docs::examples = "SCRAM-SHA-256"))]
    #[configurable(metadata(docs::examples = "SCRAM-SHA-512"))]
    pub(crate) mechanism: Option<String>,
}

impl KafkaAuthConfig {
    pub(crate) fn oauth_config(&self) -> Option<KafkaOauthConfig> {
        match &self.auth {
            Some(KafkaAuthStrategyConfig::Aws { region }) => Some(KafkaOauthConfig {
                region: region.clone(),
            }),
            None => None,
        }
    }

    pub(crate) fn apply(&self, client: &mut ClientConfig) -> crate::Result<()> {
        let aws_iam_enabled = matches!(self.auth, Some(KafkaAuthStrategyConfig::Aws { .. }));
        let sasl_enabled = self.sasl.as_ref().and_then(|s| s.enabled).unwrap_or(false);
        let tls_enabled = self.tls.as_ref().and_then(|s| s.enabled).unwrap_or(false);

        if aws_iam_enabled {
            client.set("security.protocol", "sasl_ssl");
            client.set("sasl.mechanism", "OAUTHBEARER");
        } else {
            let protocol = match (sasl_enabled, tls_enabled) {
                (false, false) => "plaintext",
                (false, true) => "ssl",
                (true, false) => "sasl_plaintext",
                (true, true) => "sasl_ssl",
            };
            client.set("security.protocol", protocol);
        }

        if sasl_enabled && !aws_iam_enabled {
            let sasl = self.sasl.as_ref().unwrap();
            if let Some(username) = &sasl.username {
                client.set("sasl.username", username.as_str());
            }
            if let Some(password) = &sasl.password {
                client.set("sasl.password", password.inner());
            }
            if let Some(mechanism) = &sasl.mechanism {
                client.set("sasl.mechanism", mechanism);
            }
        }

        if tls_enabled {
            let tls = self.tls.as_ref().unwrap();

            if let Some(verify_certificate) = &tls.options.verify_certificate {
                client.set(
                    "enable.ssl.certificate.verification",
                    verify_certificate.to_string(),
                );
            }

            if let Some(verify_hostname) = &tls.options.verify_hostname {
                client.set(
                    "ssl.endpoint.identification.algorithm",
                    if *verify_hostname { "https" } else { "none" },
                );
            }

            if let Some(path) = &tls.options.ca_file {
                let text = pathbuf_to_string(path)?;
                if text.contains(PEM_START_MARKER) {
                    client.set("ssl.ca.pem", text);
                } else {
                    client.set("ssl.ca.location", text);
                }
            }

            if let Some(path) = &tls.options.crt_file {
                let text = pathbuf_to_string(path)?;
                if text.contains(PEM_START_MARKER) {
                    client.set("ssl.certificate.pem", text);
                } else {
                    client.set("ssl.certificate.location", text);
                }
            }

            if let Some(path) = &tls.options.key_file {
                let text = pathbuf_to_string(path)?;
                if text.contains(PEM_START_MARKER) {
                    client.set("ssl.key.pem", text);
                } else {
                    client.set("ssl.key.location", text);
                }
            }

            if let Some(pass) = &tls.options.key_pass {
                client.set("ssl.key.password", pass);
            }
        }

        Ok(())
    }
}

fn pathbuf_to_string(path: &Path) -> crate::Result<&str> {
    path.to_str()
        .ok_or_else(|| KafkaError::InvalidPath { path: path.into() }.into())
}

pub(crate) struct KafkaStatisticsContext {
    pub(crate) expose_lag_metrics: bool,
    pub(crate) oauth: Option<KafkaOauthConfig>,
    pub span: Span,
}

impl ClientContext for KafkaStatisticsContext {
    const ENABLE_REFRESH_OAUTH_TOKEN: bool = true;

    fn stats(&self, statistics: Statistics) {
        // This callback get executed on a separate thread within the rdkafka library, so we need
        // to propagate the span here to attach the component tags to the emitted events.
        let _entered = self.span.enter();
        emit!(KafkaStatisticsReceived {
            statistics: &statistics,
            expose_lag_metrics: self.expose_lag_metrics,
        });
    }

    fn generate_oauth_token(
        &self,
        _oauthbearer_config: Option<&str>,
    ) -> Result<OAuthToken, Box<dyn std::error::Error>> {
        let oauth = self
            .oauth
            .as_ref()
            .ok_or_else(|| std::io::Error::other("SASL/OAUTHBEARER token generation is not configured"))?;

        #[cfg(feature = "aws-config")]
        {
            return generate_msk_iam_oauth_token(oauth);
        }

        #[cfg(not(feature = "aws-config"))]
        {
            let _ = oauth;
            Err(std::io::Error::other(
                "AWS-config feature is required for MSK IAM OAUTHBEARER token generation",
            )
            .into())
        }
    }
}

impl ConsumerContext for KafkaStatisticsContext {}

impl ProducerContext for KafkaStatisticsContext {
    type DeliveryOpaque = ();
    fn delivery(&self, _: &rdkafka::producer::DeliveryResult<'_>, _: Self::DeliveryOpaque) {}
}

#[cfg(feature = "aws-config")]
fn generate_msk_iam_oauth_token(
    oauth: &KafkaOauthConfig,
) -> Result<OAuthToken, Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(generate_msk_iam_oauth_token_inner(oauth))
}

#[cfg(feature = "aws-config")]
async fn generate_msk_iam_oauth_token_inner(
    oauth: &KafkaOauthConfig,
) -> Result<OAuthToken, Box<dyn std::error::Error>> {
    let sdk_config = aws_config::defaults(BehaviorVersion::latest()).load().await;
    let credentials_provider = sdk_config
        .credentials_provider()
        .ok_or_else(|| std::io::Error::other("No AWS credentials provider available"))?;
    let credentials = credentials_provider.provide_credentials().await?;

    let ttl_secs = token_ttl_seconds(&credentials);
    let host = format!("kafka.{}.amazonaws.com", oauth.region);
    let uri = format!("https://{host}/?Action=kafka-cluster:Connect");
    let signing_time = SystemTime::now();

    let mut request = Request::builder()
        .method(Method::GET)
        .uri(uri.as_str())
        .header(HOST, host.as_str())
        .body(Bytes::new())?;

    let headers = request
        .headers()
        .iter()
        .map(|(k, v)| {
            Ok((
                k.as_str(),
                std::str::from_utf8(v.as_bytes())
                    .map_err(|_| std::io::Error::other("invalid UTF-8 Kafka auth header"))?,
            ))
        })
        .collect::<Result<Vec<_>, std::io::Error>>()?;

    let signable_request = SignableRequest::new(
        request.method().as_str(),
        request.uri().to_string(),
        headers.into_iter(),
        SignableBody::Bytes(request.body().as_ref()),
    )?;

    let mut signing_settings = SigningSettings::default();
    signing_settings.signature_location = SignatureLocation::QueryParams;
    signing_settings.expires_in = Some(Duration::from_secs(ttl_secs));

    let identity = Identity::new(credentials, None);
    let signing_params = v4::SigningParams::builder()
        .identity(&identity)
        .region(oauth.region.as_str())
        .name("kafka-cluster")
        .time(signing_time)
        .settings(signing_settings)
        .build()
        .map_err(|error| std::io::Error::other(error.to_string()))?;

    let (signing_instructions, _) =
        aws_sigv4::http_request::sign(signable_request, &signing_params.into())?.into_parts();
    signing_instructions.apply_to_request_http0x(&mut request);

    let token = URL_SAFE_NO_PAD.encode(request.uri().to_string().as_bytes());
    let lifetime_ms = (signing_time + Duration::from_secs(ttl_secs))
        .duration_since(UNIX_EPOCH)?
        .as_millis() as i64;

    Ok(OAuthToken {
        token,
        principal_name: "msk-iam".to_string(),
        lifetime_ms,
    })
}

#[cfg(feature = "aws-config")]
fn token_ttl_seconds(credentials: &Credentials) -> u64 {
    const MAX_TTL_SECONDS: u64 = 900;

    credentials
        .expiry()
        .and_then(|expiry| expiry.duration_since(SystemTime::now()).ok())
        .map(|remaining| remaining.as_secs().clamp(1, MAX_TTL_SECONDS))
        .unwrap_or(MAX_TTL_SECONDS)
}
