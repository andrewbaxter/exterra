use {
    aargvark::{
        Aargvark,
        traits_impls::AargvarkJson,
        vark,
    },
    exterra::{
        ApplyFailed,
        ExTerra,
        Params,
        ResourceState,
    },
    std::path::PathBuf,
};

#[derive(Aargvark)]
enum Command {
    Close(EphemeralCommand),
    Create(CreateCommand),
    Delete(DeleteCommand),
    Import(ImportCommand),
    List(ListCommand),
    Modify(ModifyCommand),
    Open(CreateCommand),
    ProviderSchemask(ProviderSchemaskCommand),
    Refresh(RefreshCommand),
    Renew(EphemeralCommand),
    Schemask(SchemaskCommand),
}

#[derive(Aargvark)]
struct CreateCommand {
    params: AargvarkJson<Params>,
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
    resource_type: String,
}

#[derive(Aargvark)]
struct DeleteCommand {
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
    resource_type: String,
    state: AargvarkJson<ResourceState>,
}

#[derive(Aargvark)]
struct EphemeralCommand {
    private: String,
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
    resource_type: String,
}

#[derive(Aargvark)]
struct ImportCommand {
    id: String,
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
    resource_type: String,
}

#[derive(Aargvark)]
struct ListCommand {
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    #[derive(Aargvark)]
    struct Args {
        command: Command,
        /// Host version reported to the provider (default `1.0.0`).
        terraform_version: Option<String>,
    }

    fn print_surviving_state<T>(r: Result<T, anyhow::Error>) -> Result<T, anyhow::Error> {
        if let Err(e) = &r {
            if let Some(ApplyFailed { state: Some(state), .. }) = e.downcast_ref::<ApplyFailed>() {
                println!("{}", serde_json::to_string_pretty(state).unwrap());
            }
        }
        return r;
    }

    let args = vark::<Args>();
    let et = ExTerra::new(args.terraform_version)?.log(|l| {
        eprintln!("{} {}: {}", l.engine, l.level, l.message);
    });
    match args.command {
        Command::List(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            let mut types = p.list_resource_types();
            types.extend(
                p.list_datasource_types().into_iter().map(|t| format!("{}{}", exterra::DATA_SOURCE_PREFIX, t)),
            );
            types.extend(
                p.list_ephemeral_types().into_iter().map(|t| format!("{}{}", exterra::EPHEMERAL_PREFIX, t)),
            );
            println!("{}", serde_json::to_string_pretty(&types).unwrap());
        },
        Command::Create(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &print_surviving_state(p.create(&c.resource_type, c.params.value).await)?
                ).unwrap()
            );
        },
        Command::Open(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            println!("{}", serde_json::to_string_pretty(&p.open(&c.resource_type, c.params.value).await?).unwrap());
        },
        Command::Renew(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            let private = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &c.private)?;
            println!("{}", serde_json::to_string_pretty(&p.renew(&c.resource_type, private).await?).unwrap());
        },
        Command::Close(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            let private = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &c.private)?;
            p.close(&c.resource_type, private).await?;
        },
        Command::Modify(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &print_surviving_state(p.modify(&c.resource_type, c.state.value, c.params.value).await)?
                ).unwrap()
            );
        },
        Command::Delete(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            print_surviving_state(p.delete(&c.resource_type, c.state.value).await)?;
        },
        Command::Refresh(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            println!("{}", serde_json::to_string_pretty(&p.refresh(&c.resource_type, c.state.value).await?).unwrap());
        },
        Command::Import(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            println!("{}", serde_json::to_string_pretty(&p.import(&c.resource_type, &c.id).await?).unwrap());
        },
        Command::ProviderSchemask(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&schemask_core::Schemask::V1(p.provider_schemask()?)).unwrap()
            );
        },
        Command::Schemask(c) => {
            let p = et.provider(&c.provider, c.provider_params.map(|x| x.value).unwrap_or_default()).await?;
            let mut bindings = std::collections::BTreeMap::new();
            bindings.extend(p.params_schemask(&c.resource_type)?.bindings);
            bindings.extend(p.state_schemask(&c.resource_type)?.bindings);
            println!("{}", serde_json::to_string_pretty(&schemask_core::Schemask::V1(schemask_core::v1::SchemaskV1 {
                bindings: bindings,
                default: None,
            })).unwrap());
        },
    }
    return Ok(());
}

#[derive(Aargvark)]
struct ModifyCommand {
    params: AargvarkJson<Params>,
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
    resource_type: String,
    state: AargvarkJson<ResourceState>,
}

#[derive(Aargvark)]
struct ProviderSchemaskCommand {
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
}

#[derive(Aargvark)]
struct RefreshCommand {
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
    resource_type: String,
    state: AargvarkJson<ResourceState>,
}

#[derive(Aargvark)]
struct SchemaskCommand {
    provider: PathBuf,
    provider_params: Option<AargvarkJson<Params>>,
    resource_type: String,
}
