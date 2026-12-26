use {
    crate::{
        LogHandler,
        LogLevel,
        ProviderLog,
        encoding::SchemaBlock,
    },
    rustls::crypto::CryptoProvider,
    std::sync::Arc,
};

pub(crate) trait ProviderInnerImpl {
    async fn apply(
        &self,
        resource_type: &str,
        prior_state: Vec<u8>,
        planned_state: Vec<u8>,
        config: Vec<u8>,
        planned_private: Vec<u8>,
    ) -> Result<ApplyResult, anyhow::Error>;
    async fn close_ephemeral(&self, type_: &str, private: Vec<u8>) -> Result<(), anyhow::Error>;
    fn get_datasource_schema(&self, type_: &str) -> Result<SchemaBlock, anyhow::Error>;
    fn get_ephemeral_schema(&self, type_: &str) -> Result<SchemaBlock, anyhow::Error>;
    fn get_provider_schema(&self) -> SchemaBlock;
    fn get_resource_schema(&self, type_: &str) -> Result<SchemaBlock, anyhow::Error>;
    fn get_resource_schema_version(&self, type_: &str) -> Result<i64, anyhow::Error>;
    async fn import(&self, resource_type: &str, id: &str) -> Result<StateResult, anyhow::Error>;
    fn list_datasource_types(&self) -> Vec<String>;
    fn list_ephemeral_types(&self) -> Vec<String>;
    fn list_resource_types(&self) -> Vec<String>;
    async fn open_ephemeral(&self, type_: &str, config: Vec<u8>) -> Result<OpenResult, anyhow::Error>;
    async fn plan(
        &self,
        resource_type: &str,
        prior_state: Vec<u8>,
        proposed_new_state: Vec<u8>,
        config: Vec<u8>,
        prior_private: Vec<u8>,
    ) -> Result<PlanResult, anyhow::Error>;
    fn process_id(&self) -> u32;
    async fn read(
        &self,
        resource_type: &str,
        current_state: Vec<u8>,
        private: Vec<u8>,
    ) -> Result<StateResult, anyhow::Error>;
    async fn read_datasource(&self, type_: &str, config: Vec<u8>) -> Result<Vec<u8>, anyhow::Error>;
    async fn renew_ephemeral(&self, type_: &str, private: Vec<u8>) -> Result<RenewResult, anyhow::Error>;
    async fn upgrade_resource_state(
        &self,
        resource_type: &str,
        version: i64,
        raw_state_json: Vec<u8>,
    ) -> Result<Vec<u8>, anyhow::Error>;
}

pub(crate) struct ApplyResult {
    pub error: Option<anyhow::Error>,
    pub state: StateResult,
}

pub(crate) fn emit_log(
    log: &Option<LogHandler>,
    engine: &str,
    level: LogLevel,
    message: String,
    fields: serde_json::Map<String, serde_json::Value>,
) {
    if let Some(log) = log {
        log(&ProviderLog {
            engine: engine.to_string(),
            level: level,
            message: message,
            fields: fields,
        });
    }
}

pub(crate) struct OpenResult {
    pub private: Vec<u8>,
    pub renew_at: Option<std::time::SystemTime>,
    pub result: Vec<u8>,
}

pub(crate) struct PlanResult {
    pub planned_private: Vec<u8>,
    pub planned_state: Vec<u8>,
    /// True when the provider requires destroy-then-recreate for this change.
    pub requires_replace: Vec<Vec<String>>,
}

#[derive(Clone)]
pub(crate) struct ProviderShared {
    pub(crate) crypto: Arc<CryptoProvider>,
    pub(crate) log: Option<LogHandler>,
    pub(crate) own_priv_der: Vec<u8>,
    pub(crate) own_pub_der: Vec<u8>,
    pub(crate) own_pub_pem: String,
    /// Host version reported to providers in `ConfigureProvider`.
    pub(crate) terraform_version: String,
}

pub(crate) struct RenewResult {
    pub private: Vec<u8>,
    pub renew_at: Option<std::time::SystemTime>,
}

/// A resource state as returned by the provider: the msgpack cty value plus the
/// provider's opaque private bytes which must be stored alongside it and handed
/// back on the next request.
pub(crate) struct StateResult {
    pub private: Vec<u8>,
    pub state: Vec<u8>,
}
