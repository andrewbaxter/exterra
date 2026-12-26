mod v5;
mod v6;
pub(crate) mod v_;

use {
    anyhow::{
        Context as _,
        Result,
        bail,
    },
    crate::{
        encoding::{
            SchemaBlock,
            encode_block,
        },
        provider::v_::ProviderShared,
    },
    hyper_util::rt::TokioIo,
    rustls::{
        DigitallySignedStruct,
        client::danger::{
            HandshakeSignatureValid,
            ServerCertVerified,
            ServerCertVerifier,
        },
        pki_types::{
            CertificateDer,
            PrivateKeyDer,
            PrivatePkcs8KeyDer,
            UnixTime,
        },
    },
    std::{
        path::Path,
        pin::Pin,
        process::{
            Child,
            Command,
            Stdio,
        },
        sync::Arc,
        task::{
            Context,
            Poll,
        },
    },
    tokio::{
        io::{
            AsyncBufReadExt,
            AsyncRead,
            AsyncWrite,
            BufReader,
            ReadBuf,
        },
        net::TcpStream,
    },
    tokio_rustls::TlsConnector,
    tonic::transport::{
        Endpoint,
        Uri,
    },
    tower::service_fn,
};

pub(crate) fn classify_log_line(
    line: &str,
    in_panic: &mut bool,
) -> (crate::LogLevel, String, serde_json::Map<String, serde_json::Value>) {
    if let Ok(serde_json::Value::Object(mut m)) = serde_json::from_str::<serde_json::Value>(line) {
        let level =
            m.get("@level").and_then(|v| v.as_str()).and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                "trace" => Some(crate::LogLevel::Trace),
                "debug" => Some(crate::LogLevel::Debug),
                "info" => Some(crate::LogLevel::Info),
                "warn" | "warning" => Some(crate::LogLevel::Warn),
                "error" => Some(crate::LogLevel::Error),
                _ => None,
            });
        let Some(level) = level else {
            return (crate::LogLevel::Debug, line.to_string(), serde_json::Map::new());
        };
        m.remove("@level");
        let message = match m.remove("@message") {
            Some(serde_json::Value::String(message)) => message,
            _ => line.to_string(),
        };
        return (level, message, m);
    }
    let dated = line.find('[').filter(|&i| {
        return i > 0 && line[..i].ends_with(' ') &&
            line[..i].chars().all(|c| c.is_ascii_digit() || "/:. ".contains(c));
    });
    let tagged = &line[dated.unwrap_or(0)..];
    let level = if tagged.starts_with("[TRACE]") {
        crate::LogLevel::Trace
    } else if tagged.starts_with("[DEBUG]") {
        crate::LogLevel::Debug
    } else if tagged.starts_with("[INFO]") {
        crate::LogLevel::Info
    } else if tagged.starts_with("[WARN]") {
        crate::LogLevel::Warn
    } else if tagged.starts_with("[ERROR]") {
        crate::LogLevel::Error
    } else if line.starts_with("panic: ") || line.starts_with("fatal error: ") {
        *in_panic = true;
        crate::LogLevel::Error
    } else if *in_panic {
        crate::LogLevel::Error
    } else {
        crate::LogLevel::Debug
    };
    return (level, line.to_string(), serde_json::Map::new());
}

pub async fn new(
    shared: &ProviderShared,
    binary: &Path,
    provider_config: serde_json::Map<String, serde_json::Value>,
) -> Result<ProviderInner, anyhow::Error> {
    struct SpawnedChild {
        child: Option<Child>,
        engine: String,
        log: Option<crate::LogHandler>,
    }

    impl Drop for SpawnedChild {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                if let Err(e) = child.kill() {
                    v_::emit_log(
                        &self.log,
                        &self.engine,
                        crate::LogLevel::Error,
                        format!("Error killing provider process after failed startup: {e}"),
                        Default::default(),
                    );
                }
                if let Err(e) = child.wait() {
                    v_::emit_log(
                        &self.log,
                        &self.engine,
                        crate::LogLevel::Error,
                        format!("Error waiting for provider process after failed startup: {e}"),
                        Default::default(),
                    );
                }
            }
        }
    }

    let engine =
        binary
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| binary.display().to_string());

    // # Launch provider binary
    let mut child = SpawnedChild {
        child: Some(Command::new(binary)
            // go-plugin magic cookie. terraform-plugin-go (used by the framework) uses a
            // 64-char value; terraform-plugin-sdk v2 uses only the first 40 chars.
            .env("TF_PLUGIN_MAGIC_COOKIE", "d602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2")
            .env("PLUGIN_PROTOCOL_VERSIONS", "6,5")
            .env("PLUGIN_CLIENT_CERT", &shared.own_pub_pem)
            .env("PLUGIN_MIN_PORT", "10000")
            .env("PLUGIN_MAX_PORT", "25000")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(if shared.log.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .spawn()
            .with_context(|| format!("Error spawning provider binary [{}]", binary.display()))?),
        engine: engine.clone(),
        log: shared.log.clone(),
    };
    if let Some(log) = &shared.log {
        let stderr =
            child.child.as_mut().expect("child is present until hand-off").stderr.take().expect("stderr was piped");
        let log = log.clone();
        let engine = engine.clone();
        let mut lines = BufReader::new(tokio::process::ChildStderr::from_std(stderr)?).lines();
        tokio::spawn(async move {
            let mut in_panic = false;
            while let Ok(Some(line)) = lines.next_line().await {
                let (level, message, fields) = classify_log_line(&line, &mut in_panic);
                v_::emit_log(&Some(log.clone()), &engine, level, message, fields);
            }
        });
    }

    // # Get proto details from first line of child stdout
    let child_stdout =
        child.child.as_mut().expect("child is present until hand-off").stdout.take().expect("stdout was piped");
    let handshake_line = {
        let mut r = BufReader::new(tokio::process::ChildStdout::from_std(child_stdout)?);
        let mut l = String::new();
        r.read_line(&mut l).await.context("Error reading provider handshake")?;
        l
    };
    let handshake_parts: Vec<&str> = handshake_line.trim().split('|').collect();
    if handshake_parts.len() < 6 {
        bail!("unexpected handshake line (expected 6 '|'-delimited fields): {handshake_line:?}");
    }
    let proto_version: u32 = handshake_parts[1].parse().context("parsing app proto version")?;

    #[derive(Debug, Clone)]
    struct TcpAddr {
        host: String,
        port: u16,
    }

    #[derive(Debug)]
    enum Addr {
        Tcp(TcpAddr),
        Unix(String),
    }

    let proto_addr = match handshake_parts[2] {
        "tcp" => {
            let (host, port) = handshake_parts[3].rsplit_once(':').context("no port in TCP address")?;
            Addr::Tcp(TcpAddr {
                host: host.to_string(),
                port: port.parse()?,
            })
        },
        "unix" => Addr::Unix(handshake_parts[3].to_string()),
        other => bail!("unsupported network type: {other}"),
    };
    let provider_cert_der = if handshake_parts[5].is_empty() {
        Vec::new()
    } else {
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            handshake_parts[5],
        ).context("base64-decoding server cert")?
    };

    // # Open provider proto connection
    let channel_connector = TlsConnector::from(Arc::new({
        /// go-plugin generates server certs with CA:true (they are self-signed). rustls
        /// rejects CA certs used as end-entity certs during normal chain validation, so we
        /// bypass chain validation entirely and just pin the exact DER bytes that were
        /// received in the handshake line.
        #[derive(Debug)]
        struct PinnedCertVerifier {
            crypto: Arc<rustls::crypto::CryptoProvider>,
            expected_der: Vec<u8>,
        }

        impl ServerCertVerifier for PinnedCertVerifier {
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                return self.crypto.signature_verification_algorithms.supported_schemes();
            }

            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: UnixTime,
            ) -> std::result::Result<ServerCertVerified, rustls::Error> {
                if end_entity.as_ref() == self.expected_der.as_slice() {
                    return Ok(ServerCertVerified::assertion());
                } else {
                    return Err(rustls::Error::General("server certificate pin mismatch".into()));
                }
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                return rustls::crypto::verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &self.crypto.signature_verification_algorithms,
                );
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                return rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &self.crypto.signature_verification_algorithms,
                );
            }
        }

        let verifier = Arc::new(PinnedCertVerifier {
            expected_der: provider_cert_der.to_vec(),
            crypto: shared.crypto.clone(),
        });
        let mut tls_cfg =
            rustls::ClientConfig::builder_with_provider(shared.crypto.clone())
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_auth_cert(
                    vec![CertificateDer::from(shared.own_pub_der.to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(shared.own_priv_der.to_vec())),
                )?;

        // gRPC requires HTTP/2; advertise h2 via ALPN so the TLS handshake negotiates the
        // right protocol.
        tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        tls_cfg
    }));

    struct TlsIo<T>(tokio_rustls::client::TlsStream<T>);

    impl<T: Unpin> hyper_util::client::legacy::connect::Connection for TlsIo<T> {
        fn connected(&self) -> hyper_util::client::legacy::connect::Connected {
            return hyper_util::client::legacy::connect::Connected::new();
        }
    }

    impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsIo<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            return Pin::new(&mut self.0).poll_read(cx, buf);
        }
    }

    impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsIo<T> {
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            return Pin::new(&mut self.0).poll_flush(cx);
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            return Pin::new(&mut self.0).poll_shutdown(cx);
        }

        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            return Pin::new(&mut self.0).poll_write(cx, buf);
        }
    }

    let server_name: rustls::pki_types::ServerName<'static> = "localhost".to_string().try_into()?;
    let channel = match proto_addr {
        Addr::Tcp(tcp) => {
            let ch =
                Endpoint::try_from(format!("https://{}:{}", tcp.host, tcp.port))?
                    .connect_with_connector(service_fn(move |_: Uri| {
                        let connector = channel_connector.clone();
                        let sn = server_name.clone();
                        let tcp = tcp.clone();
                        return async move {
                            let stream = TcpStream::connect((tcp.host.as_str(), tcp.port)).await?;
                            let tls = connector.connect(sn, stream).await?;
                            return Ok::<_, std::io::Error>(TokioIo::new(TlsIo(tls)));
                        };
                    }))
                    .await?;
            ch
        },
        #[cfg(not(unix))]
        Addr::Unix(path) => bail!("the provider listens on unix socket {path}, which this platform can't connect to"),
        #[cfg(unix)]
        Addr::Unix(path) => {
            let path = path.clone();
            let ch = Endpoint::try_from("http://localhost")?.connect_with_connector(service_fn(move |_: Uri| {
                let connector = channel_connector.clone();
                let sn = server_name.clone();
                let path = path.clone();
                return async move {
                    let stream = tokio::net::UnixStream::connect(&path).await?;
                    let tls = connector.connect(sn, stream).await?;
                    return Ok::<_, std::io::Error>(TokioIo::new(TlsIo(tls)));
                };
            })).await?;
            ch
        },
    };
    let child = child.child.take().expect("child is present until hand-off");
    match proto_version {
        5 => {
            let mut this = v5::ProviderInner {
                c: v5::proto::provider_client::ProviderClient::new(channel)
                    .max_decoding_message_size(usize::MAX)
                    .max_encoding_message_size(usize::MAX),
                schema: Default::default(),
                process: child,
                engine: engine,
                log: shared.log.clone(),
                config_mp: Vec::new(),
                terraform_version: shared.terraform_version.clone(),
                configured: Default::default(),
            };
            this.schema = this.c.get_schema(v5::proto::get_provider_schema::Request {}).await?.into_inner();
            this.check_diags(&this.schema.diagnostics)?;
            let provider_block = v5::convert_block(this.schema.provider.as_ref().and_then(|s| s.block.as_ref()))?;
            encode_block(
                &provider_block.attrs,
                &provider_block.blocks,
                &provider_config,
                &[],
                &mut Vec::new(),
                &mut this.config_mp,
            )?;
            return Ok(ProviderInner::V5(this));
        },
        6 => {
            let mut this = v6::ProviderInner {
                c: v6::proto::provider_client::ProviderClient::new(channel)
                    .max_decoding_message_size(usize::MAX)
                    .max_encoding_message_size(usize::MAX),
                schema: Default::default(),
                process: child,
                engine: engine,
                log: shared.log.clone(),
                config_mp: Vec::new(),
                terraform_version: shared.terraform_version.clone(),
                configured: Default::default(),
            };
            this.schema = this.c.get_provider_schema(v6::proto::get_provider_schema::Request {}).await?.into_inner();
            this.check_diags(&this.schema.diagnostics)?;
            let provider_block = v6::convert_block(this.schema.provider.as_ref().and_then(|s| s.block.as_ref()))?;
            encode_block(
                &provider_block.attrs,
                &provider_block.blocks,
                &provider_config,
                &[],
                &mut Vec::new(),
                &mut this.config_mp,
            )?;
            return Ok(ProviderInner::V6(this));
        },
        v => {
            return Err(anyhow::anyhow!("Unknown plugin protocol version {}", v));
        },
    };
}

pub enum ProviderInner {
    V5(v5::ProviderInner),
    V6(v6::ProviderInner),
}

impl v_::ProviderInnerImpl for ProviderInner {
    async fn apply(
        &self,
        resource_type: &str,
        prior_state: Vec<u8>,
        planned_state: Vec<u8>,
        config: Vec<u8>,
        planned_private: Vec<u8>,
    ) -> std::result::Result<v_::ApplyResult, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => {
                return v.apply(resource_type, prior_state, planned_state, config, planned_private).await;
            },
            ProviderInner::V6(v) => {
                return v.apply(resource_type, prior_state, planned_state, config, planned_private).await;
            },
        }
    }

    async fn close_ephemeral(&self, type_: &str, private: Vec<u8>) -> std::result::Result<(), anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.close_ephemeral(type_, private).await,
            ProviderInner::V6(v) => return v.close_ephemeral(type_, private).await,
        }
    }

    fn get_datasource_schema(&self, type_: &str) -> std::result::Result<SchemaBlock, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.get_datasource_schema(type_),
            ProviderInner::V6(v) => return v.get_datasource_schema(type_),
        }
    }

    fn get_ephemeral_schema(&self, type_: &str) -> std::result::Result<SchemaBlock, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.get_ephemeral_schema(type_),
            ProviderInner::V6(v) => return v.get_ephemeral_schema(type_),
        }
    }

    fn get_provider_schema(&self) -> SchemaBlock {
        match self {
            ProviderInner::V5(v) => return v.get_provider_schema(),
            ProviderInner::V6(v) => return v.get_provider_schema(),
        }
    }

    fn get_resource_schema(&self, type_: &str) -> std::result::Result<SchemaBlock, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.get_resource_schema(type_),
            ProviderInner::V6(v) => return v.get_resource_schema(type_),
        }
    }

    fn get_resource_schema_version(&self, type_: &str) -> std::result::Result<i64, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.get_resource_schema_version(type_),
            ProviderInner::V6(v) => return v.get_resource_schema_version(type_),
        }
    }

    async fn import(&self, resource_type: &str, id: &str) -> std::result::Result<v_::StateResult, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.import(resource_type, id).await,
            ProviderInner::V6(v) => return v.import(resource_type, id).await,
        }
    }

    fn list_datasource_types(&self) -> Vec<String> {
        match self {
            ProviderInner::V5(v) => return v.list_datasource_types(),
            ProviderInner::V6(v) => return v.list_datasource_types(),
        }
    }

    fn list_ephemeral_types(&self) -> Vec<String> {
        match self {
            ProviderInner::V5(v) => return v.list_ephemeral_types(),
            ProviderInner::V6(v) => return v.list_ephemeral_types(),
        }
    }

    fn list_resource_types(&self) -> Vec<String> {
        match self {
            ProviderInner::V5(v) => return v.list_resource_types(),
            ProviderInner::V6(v) => return v.list_resource_types(),
        }
    }

    async fn open_ephemeral(
        &self,
        type_: &str,
        config: Vec<u8>,
    ) -> std::result::Result<v_::OpenResult, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.open_ephemeral(type_, config).await,
            ProviderInner::V6(v) => return v.open_ephemeral(type_, config).await,
        }
    }

    async fn plan(
        &self,
        resource_type: &str,
        prior_state: Vec<u8>,
        proposed_new_state: Vec<u8>,
        config: Vec<u8>,
        prior_private: Vec<u8>,
    ) -> std::result::Result<v_::PlanResult, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => {
                return v.plan(resource_type, prior_state, proposed_new_state, config, prior_private).await;
            },
            ProviderInner::V6(v) => {
                return v.plan(resource_type, prior_state, proposed_new_state, config, prior_private).await;
            },
        }
    }

    fn process_id(&self) -> u32 {
        match self {
            ProviderInner::V5(v) => return v.process_id(),
            ProviderInner::V6(v) => return v.process_id(),
        }
    }

    async fn read(
        &self,
        resource_type: &str,
        current_state: Vec<u8>,
        private: Vec<u8>,
    ) -> std::result::Result<v_::StateResult, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.read(resource_type, current_state, private).await,
            ProviderInner::V6(v) => return v.read(resource_type, current_state, private).await,
        }
    }

    async fn read_datasource(&self, type_: &str, config: Vec<u8>) -> std::result::Result<Vec<u8>, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.read_datasource(type_, config).await,
            ProviderInner::V6(v) => return v.read_datasource(type_, config).await,
        }
    }

    async fn renew_ephemeral(
        &self,
        type_: &str,
        private: Vec<u8>,
    ) -> std::result::Result<v_::RenewResult, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.renew_ephemeral(type_, private).await,
            ProviderInner::V6(v) => return v.renew_ephemeral(type_, private).await,
        }
    }

    async fn upgrade_resource_state(
        &self,
        resource_type: &str,
        version: i64,
        raw_state_json: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, anyhow::Error> {
        match self {
            ProviderInner::V5(v) => return v.upgrade_resource_state(resource_type, version, raw_state_json).await,
            ProviderInner::V6(v) => return v.upgrade_resource_state(resource_type, version, raw_state_json).await,
        }
    }
}
