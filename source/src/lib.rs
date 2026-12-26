/// Serde adapter so provider private bytes appear as base64 in JSON state files.
mod base64_bytes {
    use serde::{
        Deserialize,
        Deserializer,
        Serializer,
    };

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        return base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &s,
        ).map_err(serde::de::Error::custom);
    }

    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        return serializer.serialize_str(&base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes));
    }
}
mod encoding;
mod provider;

#[cfg(test)]
mod tests {
    use {
        anyhow::Context,
        crate::{
            ExTerra,
            LogLevel,
            Maskoid,
            Params,
            Provider,
            ProviderLog,
            ResourceState,
            encoding::{
                SchemaAttr,
                SchemaAttrType,
                SchemaAttrTypeCty,
                SchemaBlock,
                SchemaNestedBlock,
                SchemaNesting,
                encode_block,
                msgpack_to_json,
                normalize_legacy_block,
                proposed_new_block,
            },
        },
        serde_json::json,
        std::path::{
            Path,
            PathBuf,
        },
        tempfile::TempDir,
    };

    /// The same `local` provider built for protocol 5 and protocol 6; every provider
    /// test runs against both.
    const BINARIES: [&str; 2] = ["terraform-provider-local_v2.8.0_x5", "terraform-provider-local_v2.8.0_x6"];
    const DATASOURCE_TYPE: &str = "data.local_file";
    const EPHEMERAL_TYPE: &str = "ephemeral.local_command";
    const RESOURCE_TYPE: &str = "local_file";
    const UNKNOWN_BYTES: [u8; 3] = [0xD4, 0x00, 0x00];

    fn cty(name: &str, type_: &str, required: bool, optional: bool, computed: bool) -> SchemaAttr {
        return SchemaAttr {
            name: name.to_string(),
            required: required,
            optional: optional,
            computed: computed,
            sensitive: false,
            write_only: false,
            deprecated: false,
            deprecation_message: String::new(),
            description: String::new(),
            type_: SchemaAttrType::Cty(
                SchemaAttrTypeCty { type_json: serde_json::to_vec(&json!(type_)).unwrap() },
            ),
        };
    }

    fn decode(mp: &[u8]) -> serde_json::Value {
        let mut rd = mp;
        return msgpack_to_json(rmpv::decode::read_value(&mut rd).unwrap()).unwrap();
    }

    fn file_params(target: &Path, content: &str) -> Params {
        return Params(
            [
                ("filename".to_string(), serde_json::Value::String(target.to_str().unwrap().to_string())),
                ("content".to_string(), serde_json::Value::String(content.to_string())),
            ]
                .into_iter()
                .collect(),
        );
    }

    /// `kill -0` reports whether a pid exists without signalling it.  Used instead of
    /// `/proc` because sandboxes may mount a `/proc` from a different pid namespace.
    fn pid_alive(pid: u32) -> bool {
        return std::process::Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("kill should be runnable")
            .success();
    }

    async fn provider(binary: &str) -> Result<Provider, anyhow::Error> {
        let et = ExTerra::new(None)?;
        return Ok(
            et
                .provider(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(binary), Default::default())
                .await
                .with_context(|| format!("Error starting provider [{}]", binary))?,
        );
    }

    #[test]
    fn provider_stderr_lines_are_classified_like_go_plugin() {
        use crate::provider::classify_log_line;

        let mut in_panic = false;
        let mut level = |line: &str| classify_log_line(line, &mut in_panic).0;
        assert_eq!(level(r#"{"@level":"warn","@message":"m","tf_resource_type":"t"}"#), LogLevel::Warn);
        assert_eq!(level(r#"{"@level":"INFO","@message":"m"}"#), LogLevel::Info);
        assert_eq!(level(r#"{"msg":"no level"}"#), LogLevel::Debug);
        assert_eq!(level("[DEBUG] request body"), LogLevel::Debug);
        assert_eq!(level("2026/12/14 12:03:41 [WARN] deprecated"), LogLevel::Warn);
        assert_eq!(level("[ERROR] boom"), LogLevel::Error);
        assert_eq!(level("plain chatter"), LogLevel::Debug);
        assert_eq!(level("panic: runtime error"), LogLevel::Error);
        assert_eq!(level("goroutine 1 [running]:"), LogLevel::Error);
        assert_eq!(level("[INFO] still tagged"), LogLevel::Info);
        assert!(LogLevel::Trace < LogLevel::Debug && LogLevel::Debug < LogLevel::Info);
        assert!(LogLevel::Info < LogLevel::Warn && LogLevel::Warn < LogLevel::Error);
        let (_, message, fields) =
            classify_log_line(r#"{"@level":"error","@message":"m","tf_resource_type":"t"}"#, &mut false);
        assert_eq!(message, "m");
        assert_eq!(fields["tf_resource_type"], "t");
    }

    async fn run_create(
        p: &Provider,
        target_file: &Path,
        content: &str,
    ) -> anyhow::Result<ResourceState, anyhow::Error> {
        let state =
            p
                .create(
                    RESOURCE_TYPE,
                    Params(
                        [
                            (
                                "filename".to_string(),
                                serde_json::Value::String(target_file.to_str().unwrap().to_string()),
                            ),
                            ("content".to_string(), serde_json::Value::String(content.to_string())),
                        ]
                            .into_iter()
                            .collect(),
                    ),
                )
                .await?;
        return Ok(state);
    }

    #[test]
    fn state_blocks_are_optional_only_when_terraform_can_leave_them_out() -> anyhow::Result<()> {
        let nested = |name: &str, nesting: SchemaNesting, min_items: i64| SchemaNestedBlock {
            name: name.to_string(),
            nesting: nesting,
            min_items: min_items,
            max_items: 0,
            block: SchemaBlock::default(),
        };
        let block = SchemaBlock {
            blocks: vec![
                nested("list", SchemaNesting::List, 0),
                nested("required_list", SchemaNesting::List, 1),
                nested("set", SchemaNesting::Set, 0),
                nested("single", SchemaNesting::Single, 0),
                nested("group", SchemaNesting::Group, 0),
                nested("map", SchemaNesting::Map, 0),
            ],
            ..Default::default()
        };
        let optional = |include_computed_only: bool| -> anyhow::Result<Vec<String>> {
            let Maskoid::Record(r) =
                crate::block_to_schemask_record(&block.attrs, &block.blocks, "", include_computed_only)? else {
                    anyhow::bail!("a block is a record");
                };
            return Ok(
                r
                    .fields
                    .iter()
                    .filter(|(_, f)| matches!(f.maskoid, Maskoid::Option(_)))
                    .map(|(k, _)| k.clone())
                    .collect(),
            );
        };
        assert_eq!(optional(true)?, vec!["map", "single"], "state");
        assert_eq!(optional(false)?, vec!["group", "list", "map", "set", "single"], "params");
        return Ok(());
    }

    #[tokio::test]
    async fn test_create_datasource_reads_file() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let target = work_dir.path().join("input.txt");
            std::fs::write(&target, "datasource content")?;
            let p = provider(binary).await?;
            let state =
                p
                    .create(
                        DATASOURCE_TYPE,
                        Params(
                            [
                                (
                                    "filename".to_string(),
                                    serde_json::Value::String(target.to_str().unwrap().to_string()),
                                ),
                            ]
                                .into_iter()
                                .collect(),
                        ),
                    )
                    .await?;
            assert_eq!(state.state["content"], "datasource content");
        }
        return Ok(());
    }

    #[tokio::test]
    async fn test_create_failure_is_apply_failed() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let blocker = work_dir.path().join("not_a_dir");
            std::fs::write(&blocker, "")?;
            let p = provider(binary).await?;
            let err = run_create(&p, &blocker.join("hello.txt"), "x").await.expect_err("create should fail");
            let failed = err.downcast_ref::<crate::ApplyFailed>().expect("error should be ApplyFailed");
            assert_eq!(failed.resource_type, RESOURCE_TYPE);
            assert!(failed.state.is_none(), "nothing was created, so no state should be returned");
        }
        return Ok(());
    }

    #[tokio::test]
    async fn test_create_writes_file() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let target = work_dir.path().join("hello.txt");
            let p = provider(binary).await?;
            run_create(&p, &target, "hello exterra").await?;
            assert!(target.exists(), "managed file was not created");
            assert_eq!(std::fs::read_to_string(&target)?, "hello exterra");
        }
        return Ok(());
    }

    #[tokio::test]
    async fn test_delete_removes_file() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let target = work_dir.path().join("hello.txt");
            let p = provider(binary).await?;
            let state = run_create(&p, &target, "to be deleted").await?;
            assert!(target.exists(), "file should exist before delete");
            p.delete(RESOURCE_TYPE, state).await?;
            assert!(!target.exists(), "managed file should have been deleted");
        }
        return Ok(());
    }

    #[tokio::test]
    async fn test_describe_lists_types_and_logs_reach_the_handler() -> anyhow::Result<()> {
        for binary in BINARIES {
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<ProviderLog>::new()));
            let et = ExTerra::new(None)?.log({
                let seen = seen.clone();
                move |l| seen.lock().unwrap().push(l.clone())
            });
            let p = et.describe(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(binary)).await?;
            assert!(p.list_resource_types().contains(&RESOURCE_TYPE.to_string()), "{:?}", p.list_resource_types());
            assert!(p.list_datasource_types().contains(&"local_file".to_string()), "{:?}", p.list_datasource_types());
            let missing = p.import(RESOURCE_TYPE, "/nonexistent/exterra-import-test").await.unwrap_err();
            assert!(format!("{missing:#}").contains("does not support import"), "{missing:#}");
            let logged = || {
                let seen = seen.lock().unwrap();
                return seen.iter().any(|l| l.level == LogLevel::Info && l.engine == binary) &&
                    seen.iter().any(|l| l.resource() == Some(RESOURCE_TYPE));
            };
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !logged() && std::time::Instant::now() < until {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(logged(), "{:?}", seen.lock().unwrap());
        }
        return Ok(());
    }

    #[test]
    fn test_encode_nested_blocks() -> anyhow::Result<()> {
        let block = SchemaBlock {
            attrs: vec![cty("name", "string", true, false, false), cty("id", "string", false, false, true)],
            blocks: vec![SchemaNestedBlock {
                name: "single".to_string(),
                nesting: SchemaNesting::Single,
                min_items: 0,
                max_items: 0,
                block: SchemaBlock {
                    attrs: vec![cty("a", "string", false, true, false)],
                    blocks: vec![],
                    ..Default::default()
                },
            }, SchemaNestedBlock {
                name: "group".to_string(),
                nesting: SchemaNesting::Group,
                min_items: 0,
                max_items: 0,
                block: SchemaBlock {
                    attrs: vec![cty("a", "string", false, true, false)],
                    blocks: vec![],
                    ..Default::default()
                },
            }, SchemaNestedBlock {
                name: "list".to_string(),
                nesting: SchemaNesting::List,
                min_items: 0,
                max_items: 0,
                block: SchemaBlock {
                    attrs: vec![cty("a", "string", false, true, false), cty("c", "string", false, false, true)],
                    blocks: vec![],
                    ..Default::default()
                },
            }, SchemaNestedBlock {
                name: "map".to_string(),
                nesting: SchemaNesting::Map,
                min_items: 0,
                max_items: 0,
                block: SchemaBlock {
                    attrs: vec![cty("a", "string", false, true, false)],
                    blocks: vec![],
                    ..Default::default()
                },
            }],
            ..Default::default()
        };
        let serde_json::Value::Object(values) = json!({
            "name": "x",
            "list":[{
                "a": "one"
            }],
            "map": {
                "k": {
                    "a": "v"
                }
            },
        }) else {
            unreachable!();
        };

        // Config: absent blocks take Terraform's absent-block shapes, computed stays null.
        let mut buf = Vec::new();
        encode_block(&block.attrs, &block.blocks, &values, &[], &mut Vec::new(), &mut buf)?;
        assert_eq!(decode(&buf), json!({
            "name": "x",
            "id": null,
            "single": null,
            "group": {
                "a": null
            },
            "list":[{
                "a": "one",
                "c": null
            }],
            "map": {
                "k": {
                    "a": "v"
                }
            },
        }));
        assert!(!buf.windows(3).any(|w| w == UNKNOWN_BYTES), "encoding must not produce unknowns");
        return Ok(());
    }

    #[tokio::test]
    async fn test_ephemeral_resources_open_and_close() -> anyhow::Result<()> {
        for binary in BINARIES {
            let p = provider(binary).await?;
            assert!(p.list_ephemeral_types().contains(&"local_command".to_string()), "{:?}", p.list_ephemeral_types());
            let opened =
                p
                    .open(
                        EPHEMERAL_TYPE,
                        Params(
                            [
                                ("command".to_string(), serde_json::Value::String("echo".to_string())),
                                ("arguments".to_string(), json!(["hi"])),
                            ]
                                .into_iter()
                                .collect(),
                        ),
                    )
                    .await?;
            assert_eq!(opened.result["stdout"], "hi\n");
            assert_eq!(opened.renew_at, None);
            let renewed = p.renew(EPHEMERAL_TYPE, opened.private.clone()).await;
            assert!(
                renewed.is_err_and(|e| format!("{e:#}").contains("Renew Not Implemented")),
                "renewal reaches the provider, which has nothing to renew"
            );
            p.close(EPHEMERAL_TYPE, opened.private).await?;
        }
        return Ok(());
    }

    #[test]
    fn test_legacy_null_blocks_normalize_like_terraform() -> anyhow::Result<()> {
        let nested = |name: &str, nesting: SchemaNesting, block: SchemaBlock| SchemaNestedBlock {
            name: name.to_string(),
            nesting: nesting,
            min_items: 0,
            max_items: 0,
            block: block,
        };
        let leaf = SchemaBlock {
            attrs: vec![cty("a", "string", false, true, false)],
            blocks: vec![nested("inner", SchemaNesting::List, SchemaBlock::default())],
            ..Default::default()
        };
        let block = SchemaBlock {
            attrs: vec![cty("name", "string", true, false, false)],
            blocks: vec![
                nested("list", SchemaNesting::List, leaf.clone()),
                nested("set", SchemaNesting::Set, leaf.clone()),
                nested("single", SchemaNesting::Single, leaf.clone()),
                nested("group", SchemaNesting::Group, leaf.clone()),
                nested("map", SchemaNesting::Map, leaf.clone()),
                nested("filled", SchemaNesting::List, leaf.clone()),
            ],
            ..Default::default()
        };
        let mut state = json!({
            "name": "x",
            "list": null,
            "single": null,
            "group": null,
            "map": null,
            "filled":[{
                "a": "v",
                "inner": null
            }],
        });
        normalize_legacy_block(&block, &mut state);
        assert_eq!(state, json!({
            "name": "x",
            "list":[],
            "set":[],
            "single": null,
            "group": {
                "a": null,
                "inner":[]
            },
            "map": null,
            "filled":[{
                "a": "v",
                "inner":[]
            }],
        }));
        return Ok(());
    }

    #[tokio::test]
    async fn test_modify_omitted_param_is_null_not_prior() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let target = work_dir.path().join("hello.txt");
            let p = provider(binary).await?;
            let state = run_create(&p, &target, "original content").await?;
            let err =
                p
                    .modify(
                        RESOURCE_TYPE,
                        state,
                        Params(
                            [
                                (
                                    "filename".to_string(),
                                    serde_json::Value::String(target.to_str().unwrap().to_string()),
                                ),
                            ]
                                .into_iter()
                                .collect(),
                        ),
                    )
                    .await
                    .expect_err("omitting a ForceNew param should require replacement");
            assert!(err.to_string().contains("deleted and recreated"), "unexpected error: {}", err);
        }
        return Ok(());
    }

    #[tokio::test]
    async fn test_modify_requires_replace_errors() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let target = work_dir.path().join("hello.txt");
            let p = provider(binary).await?;
            let state = run_create(&p, &target, "original content").await?;
            let params =
                Params(
                    [
                        (format!("filename"), serde_json::Value::String(target.to_str().unwrap().to_string())),
                        (format!("content"), serde_json::Value::String(format!("updated content"))),
                    ]
                        .into_iter()
                        .collect(),
                );
            let same =
                Params(
                    [
                        (format!("filename"), serde_json::Value::String(target.to_str().unwrap().to_string())),
                        (format!("content"), serde_json::Value::String(format!("original content"))),
                    ]
                        .into_iter()
                        .collect(),
                );
            let unchanged = p.plan_modify("local_file", state.clone(), same, &[]).await?;
            assert!(unchanged.requires_replace.is_empty());
            assert!(!unchanged.changed, "planning the same params must not report a change");
            let plan = p.plan_modify("local_file", state.clone(), params.clone(), &[]).await?;
            assert_eq!(plan.requires_replace, vec![vec!["content".to_string()]]);
            assert!(plan.changed);
            let err =
                p.modify("local_file", state, params).await.expect_err("modify with ForceNew change should fail");
            let rr = err.downcast_ref::<crate::RequiresReplace>().expect("typed RequiresReplace error");
            assert_eq!(rr.paths, vec![vec!["content".to_string()]]);
        }
        return Ok(());
    }

    #[tokio::test]
    async fn test_plan_create_asks_the_provider_without_creating() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let target = work_dir.path().join("hello.txt");
            let p = provider(binary).await?;
            let plan = p.plan_create(RESOURCE_TYPE, file_params(&target, "planned"), &[]).await?;
            assert!(!target.exists(), "planning must not create the file");
            assert!(plan.changed);
            assert!(plan.requires_replace.is_empty());
            assert_eq!(plan.state["content"], json!("planned"));
            assert_eq!(plan.state["filename"], json!(target.to_str().unwrap()));
            assert_eq!(plan.state["file_permission"], json!("0777"), "{}", plan.state);
            assert!(plan.unknown.contains(&vec!["id".to_string()]), "{:?}", plan.unknown);
            assert!(plan.unknown.contains(&vec!["content_md5".to_string()]), "{:?}", plan.unknown);
            assert!(plan.state["id"].is_null());
            let mut params = file_params(&target, "");
            params.0.insert("content".to_string(), serde_json::Value::Null);
            let plan = p.plan_create(RESOURCE_TYPE, params, &[vec!["content".to_string()]]).await?;
            assert!(!target.exists());
            assert_eq!(plan.state["filename"], json!(target.to_str().unwrap()));
            assert!(plan.unknown.contains(&vec!["content".to_string()]), "{:?}", plan.unknown);
            assert!(plan.unknown.contains(&vec!["content_md5".to_string()]), "{:?}", plan.unknown);
            let mut params = Params(Default::default());
            params.0.insert("filename".to_string(), serde_json::Value::Null);
            let plan = p.plan_create(DATASOURCE_TYPE, params, &[vec!["filename".to_string()]]).await?;
            assert_eq!(plan.unknown, vec![Vec::<String>::new()]);
            assert!(plan.state.is_null());
        }
        return Ok(());
    }

    #[tokio::test]
    async fn test_plan_modify_returns_the_planned_state() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let target = work_dir.path().join("hello.txt");
            let p = provider(binary).await?;
            let state = run_create(&p, &target, "original content").await?;
            let plan =
                p.plan_modify(RESOURCE_TYPE, state.clone(), file_params(&target, "updated content"), &[]).await?;
            assert_eq!(std::fs::read_to_string(&target)?, "original content", "planning must not modify the file");
            assert!(plan.changed);
            assert_eq!(plan.requires_replace, vec![vec!["content".to_string()]]);
            assert_eq!(plan.state["content"], json!("updated content"));
            let mut params = file_params(&target, "");
            params.0.insert("content".to_string(), serde_json::Value::Null);
            let plan = p.plan_modify(RESOURCE_TYPE, state, params, &[vec!["content".to_string()]]).await?;
            assert!(plan.changed);
            assert!(plan.unknown.contains(&vec!["content".to_string()]), "{:?}", plan.unknown);
            assert_eq!(plan.state["filename"], json!(target.to_str().unwrap()));
        }
        return Ok(());
    }

    #[test]
    fn test_proposed_new_follows_terraform_rule() -> anyhow::Result<()> {
        let block = SchemaBlock {
            attrs: vec![
                cty("req", "string", true, false, false),
                cty("opt", "string", false, true, false),
                cty("opt_computed", "string", false, true, true),
                cty("computed", "string", false, false, true),
            ],
            blocks: vec![SchemaNestedBlock {
                name: "items".to_string(),
                nesting: SchemaNesting::List,
                min_items: 0,
                max_items: 0,
                block: SchemaBlock {
                    attrs: vec![cty("a", "string", false, true, false), cty("oc", "string", false, true, true)],
                    blocks: vec![],
                    ..Default::default()
                },
            }],
            ..Default::default()
        };
        let serde_json::Value::Object(prior) = json!({
            "req": "old",
            "opt": "old-opt",
            "opt_computed": "old-oc",
            "computed": "old-c",
            "items":[{
                "a": "old-a",
                "oc": "old-item-oc"
            }],
        }) else {
            unreachable!();
        };
        let serde_json::Value::Object(config) = json!({
            "req": "new",
            "items":[{
                "a": "new-a"
            }],
        }) else {
            unreachable!();
        };
        let proposed = proposed_new_block(&block.attrs, &block.blocks, Some(&prior), &config, &[], &mut Vec::new());

        // `req`: config wins.  `opt`: omitted non-computed is absent (null), not prior.
        // `opt_computed`: omitted optional+computed carries the prior value forward.
        // `computed`: pure computed is left absent so the encoder emits unknown. `items`:
        // equal-length lists pair elements by index.
        assert_eq!(serde_json::Value::Object(proposed), json!({
            "req": "new",
            "opt_computed": "old-oc",
            "computed": "old-c",
            "items":[{
                "a": "new-a",
                "oc": "old-item-oc"
            }],
        }));
        return Ok(());
    }

    #[tokio::test]
    async fn test_provider_process_exits_on_drop() -> anyhow::Result<()> {
        for binary in BINARIES {
            let p = provider(binary).await?;
            let pid = p.process_id();
            assert!(pid_alive(pid), "provider should be running");
            drop(p);

            // Drop kills and reaps the child, so the pid must be gone once drop returns.
            assert!(!pid_alive(pid), "provider process still running after drop");
        }
        return Ok(());
    }

    #[tokio::test]
    async fn test_refresh_and_private_roundtrip() -> anyhow::Result<()> {
        for binary in BINARIES {
            let work_dir = TempDir::new()?;
            let target = work_dir.path().join("hello.txt");
            let p = provider(binary).await?;
            let state = run_create(&p, &target, "refresh me").await?;

            // State must survive a JSON round trip, including the private bytes field.
            let json = serde_json::to_string(&state)?;
            let state: ResourceState = serde_json::from_str(&json)?;
            let refreshed = p.refresh(RESOURCE_TYPE, state).await?;
            assert_eq!(refreshed.state["content"], "refresh me");

            // Deleting the file out from under the provider makes refresh report it gone.
            std::fs::remove_file(&target)?;
            let gone = p.refresh(RESOURCE_TYPE, refreshed).await?;
            assert!(gone.state.is_null(), "expected null state after external delete, got {}", gone.state);
        }
        return Ok(());
    }
}

use {
    anyhow::Context,
    crate::{
        encoding::{
            SchemaAttr,
            SchemaAttrType,
            SchemaBlock,
            SchemaNestedBlock,
            SchemaNesting,
            encode_block,
            json_to_msgpack_unknowns,
            msgpack_to_json,
            msgpack_to_json_unknowns,
            normalize_legacy_block,
            null_msgpack,
            proposed_new_block,
        },
        provider::{
            ProviderInner,
            v_::{
                ProviderInnerImpl,
                ProviderShared,
            },
        },
    },
    schemask_core::{
        Maskoid,
        MaskoidField,
        v1::SchemaskV1,
    },
    serde::{
        Deserialize,
        Serialize,
    },
    std::{
        collections::BTreeMap,
        path::Path,
        sync::Arc,
    },
};

pub const DATA_SOURCE_PREFIX: &str = "data.";
pub const EPHEMERAL_PREFIX: &str = "ephemeral.";

#[derive(Debug)]
pub struct ApplyFailed {
    pub error: anyhow::Error,
    pub resource_type: String,
    pub state: Option<ResourceState>,
}

impl std::error::Error for ApplyFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        return Some(self.error.as_ref());
    }
}

impl std::fmt::Display for ApplyFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.state.is_some() {
            return write!(
                f,
                "Applying change to resource [{}] failed; the object still exists and its new state was returned",
                self.resource_type
            );
        }
        return write!(f, "Applying change to resource [{}] failed", self.resource_type);
    }
}

/// Build a record maskoid for a block.  With `include_computed_only` false
/// (params), pure-computed attributes are omitted since the user cannot set them;
/// with it true (state), they are included.  Nested blocks are optional because an
/// absent block has a well-defined meaning (empty collection or null), except in
/// params when the provider requires at least one.
///
/// Terraform properties that the maskoid shape can't express (computed defaults,
/// sensitive, deprecation, collection item limits, etc.) are attached to each
/// field's maskoid as metadata.  Only properties that are set are included.
fn block_to_schemask_record(
    attrs: &[SchemaAttr],
    blocks: &[SchemaNestedBlock],
    description: &str,
    include_computed_only: bool,
) -> Result<Maskoid, anyhow::Error> {
    /// Wrap an object maskoid in the collection implied by a nesting mode.
    fn nest_maskoid(nesting: SchemaNesting, inner: Maskoid) -> Maskoid {
        match nesting {
            SchemaNesting::Single | SchemaNesting::Group => return inner,
            SchemaNesting::List => return Maskoid::list(inner),
            SchemaNesting::Set => return Maskoid::set(inner),
            SchemaNesting::Map => return Maskoid::string_map(inner),
        }
    }

    let mut fields = BTreeMap::new();
    for attr in attrs {
        if !include_computed_only && attr.computed && !attr.optional && !attr.required {
            continue;
        }
        let inner = match &attr.type_ {
            SchemaAttrType::Cty(cty) => {
                fn cty_type_to_maskoid(type_json: &serde_json::Value) -> Result<Maskoid, anyhow::Error> {
                    match type_json {
                        serde_json::Value::String(s) => match s.as_str() {
                            "string" => return Ok(Maskoid::string()),
                            "number" => return Ok(Maskoid::float()),
                            "bool" => return Ok(Maskoid::bool()),
                            "dynamic" => return Ok(Maskoid::any()),
                            other => return Err(anyhow::anyhow!("Unknown cty primitive type: {}", other)),
                        },
                        serde_json::Value::Array(arr) if arr.len() >= 2 => {
                            let kind = match &arr[0] {
                                serde_json::Value::String(s) => s.clone(),
                                _ => return Err(anyhow::anyhow!("cty collection type kind must be a string")),
                            };
                            match kind.as_str() {
                                "list" => return Ok(Maskoid::list(cty_type_to_maskoid(&arr[1])?)),
                                "set" => return Ok(Maskoid::set(cty_type_to_maskoid(&arr[1])?)),
                                "map" => return Ok(Maskoid::string_map(cty_type_to_maskoid(&arr[1])?)),
                                "tuple" => {
                                    let elems = match &arr[1] {
                                        serde_json::Value::Array(a) => a,
                                        _ => return Err(anyhow::anyhow!("cty tuple elements must be an array")),
                                    };
                                    let mut elements = Vec::new();
                                    for elem in elems {
                                        elements.push(MaskoidField::new(cty_type_to_maskoid(elem)?));
                                    }
                                    return Ok(Maskoid::tuple(elements));
                                },
                                "object" => {
                                    let obj = match &arr[1] {
                                        serde_json::Value::Object(o) => o,
                                        _ => return Err(anyhow::anyhow!("cty object fields must be an object")),
                                    };
                                    let mut fields = BTreeMap::new();
                                    for (key, type_val) in obj {
                                        fields.insert(
                                            key.clone(),
                                            MaskoidField::new(cty_type_to_maskoid(type_val)?),
                                        );
                                    }
                                    return Ok(Maskoid::record(fields));
                                },
                                other => return Err(anyhow::anyhow!("Unknown cty collection type: {}", other)),
                            }
                        },
                        _ => return Err(anyhow::anyhow!("Invalid cty type JSON")),
                    }
                }

                cty_type_to_maskoid(
                    &serde_json::from_slice(
                        &cty.type_json,
                    ).with_context(|| format!("Error parsing cty type for attribute [{}]", attr.name))?,
                ).with_context(|| format!("Error converting cty type for attribute [{}]", attr.name))?
            },
            SchemaAttrType::Nested(nested) => {
                nest_maskoid(
                    nested.nesting,
                    block_to_schemask_record(
                        &nested.attrs,
                        &[],
                        "",
                        include_computed_only,
                    ).with_context(|| format!("Error converting nested attribute [{}]", attr.name))?,
                )
            },
        };
        let mut maskoid = if attr.required && !attr.optional {
            inner
        } else {
            Maskoid::option(inner)
        };
        let mut metadata = serde_json::Map::new();
        for (key, set) in [
            // Pure-computed attributes only appear in state, so `computed` there is implied.
            // In params every computed attribute is optional+computed, meaning the provider
            // picks a value when omitted (rather than it being null).
            ("computed", attr.computed && !include_computed_only),
            ("sensitive", attr.sensitive),
            ("write_only", attr.write_only),
            ("deprecated", attr.deprecated),
        ] {
            if set {
                metadata.insert(key.to_string(), serde_json::Value::Bool(true));
            }
        }
        if !attr.deprecation_message.is_empty() {
            metadata.insert(
                "deprecation_message".to_string(),
                serde_json::Value::String(attr.deprecation_message.clone()),
            );
        }
        if !metadata.is_empty() {
            *maskoid.metadata_mut() = Some(serde_json::Value::Object(metadata));
        }
        let mut field = MaskoidField::new(maskoid);
        if !attr.description.is_empty() {
            field = field.with_description(attr.description.clone());
        }
        fields.insert(attr.name.clone(), field);
    }
    for block in blocks {
        let inner =
            block_to_schemask_record(
                &block.block.attrs,
                &block.block.blocks,
                &block.block.description,
                include_computed_only,
            ).with_context(|| format!("Error converting nested block [{}]", block.name))?;
        let nested = nest_maskoid(block.nesting, inner);
        let present = match block.nesting {
            SchemaNesting::Single | SchemaNesting::Map => !include_computed_only && block.min_items >= 1,
            SchemaNesting::Group => include_computed_only,
            SchemaNesting::List | SchemaNesting::Set => include_computed_only || block.min_items >= 1,
        };
        let mut maskoid = if present {
            nested
        } else {
            Maskoid::option(nested)
        };
        let mut metadata = serde_json::Map::new();
        match block.nesting {
            // At most one by construction, and at least one is expressed by the field not
            // being optional.
            SchemaNesting::Single | SchemaNesting::Group => { },
            SchemaNesting::List | SchemaNesting::Set | SchemaNesting::Map => {
                if block.min_items != 0 {
                    metadata.insert("min_items".to_string(), serde_json::Value::from(block.min_items));
                }
                if block.max_items != 0 {
                    metadata.insert("max_items".to_string(), serde_json::Value::from(block.max_items));
                }
            },
        }
        if block.block.deprecated {
            metadata.insert("deprecated".to_string(), serde_json::Value::Bool(true));
        }
        if !block.block.deprecation_message.is_empty() {
            metadata.insert(
                "deprecation_message".to_string(),
                serde_json::Value::String(block.block.deprecation_message.clone()),
            );
        }
        if !metadata.is_empty() {
            *maskoid.metadata_mut() = Some(serde_json::Value::Object(metadata));
        }
        let mut field = MaskoidField::new(maskoid);
        if !block.block.description.is_empty() {
            field = field.with_description(block.block.description.clone());
        }
        fields.insert(block.name.clone(), field);
    }
    let mut record = Maskoid::record(fields);
    if !description.is_empty() {
        record = record.with_description(description);
    }
    return Ok(record);
}

fn check_schema(schema: &SchemaskV1, data: &serde_json::Value) -> Result<(), anyhow::Error> {
    return schemask_core::validate(
        &schemask_core::Schemask::V1(schema.clone()),
        None,
        data,
    ).map_err(|e| anyhow::anyhow!("schema validation failed: {}", e));
}

fn ephemeral_type(type_: &str) -> Result<&str, anyhow::Error> {
    return type_
        .strip_prefix(EPHEMERAL_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("[{}] is not an ephemeral resource type (`{EPHEMERAL_PREFIX}<type>`)", type_));
}

#[derive(Clone)]
pub struct ExTerra {
    provider_shared: ProviderShared,
}

impl ExTerra {
    pub async fn describe(&self, binary: &Path) -> Result<Provider, anyhow::Error> {
        return Ok(Provider { p: provider::new(&self.provider_shared, binary, serde_json::Map::new()).await? });
    }

    pub fn log(mut self, handler: impl Fn(&ProviderLog) + Send + Sync + 'static) -> Self {
        self.provider_shared.log = Some(Arc::new(handler));
        return self;
    }

    /// `terraform_version` is the host version reported to providers when configuring
    /// them (Terraform and OpenTofu each send their own version); defaults to `1.0.0`.
    pub fn new(terraform_version: Option<String>) -> Result<Self, anyhow::Error> {
        let key_pair =
            rcgen
            ::KeyPair
            ::generate().context("Error generating self signed tls cert for local plugin communication")?;
        let cert =
            rcgen::CertificateParams::default()
                .self_signed(&key_pair)
                .context("Error parsing self signed tls cert for local plugin communication")?;
        return Ok(ExTerra { provider_shared: ProviderShared {
            crypto: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            own_pub_pem: cert.pem(),
            own_pub_der: cert.der().to_vec(),
            own_priv_der: key_pair.serialize_der(),
            terraform_version: terraform_version.unwrap_or_else(|| "1.0.0".to_string()),
            log: None,
        } });
    }

    pub async fn provider(&self, binary: &Path, config: Params) -> Result<Provider, anyhow::Error> {
        let config_json = serde_json::Value::Object(config.0.clone());
        let provider = Provider { p: provider::new(&self.provider_shared, binary, config.0).await? };
        let schema = provider.provider_schemask()?;
        check_schema(&schema, &config_json)?;
        return Ok(provider);
    }
}

pub type LogHandler = Arc<dyn Fn(&ProviderLog) + Send + Sync>;

//# genemichaels-norm-skip
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        return f.write_str(match self {
            LogLevel::Trace => "trace",
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        });
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Opened {
    #[serde(with = "base64_bytes")]
    pub private: Vec<u8>,
    pub renew_at: Option<std::time::SystemTime>,
    pub result: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct Params(pub serde_json::Map<String, serde_json::Value>);

#[derive(Debug, Clone)]
pub struct Plan {
    pub changed: bool,
    pub requires_replace: Vec<Vec<String>>,
    pub state: serde_json::Value,
    pub unknown: Vec<Vec<String>>,
}

fn planned_state(
    block: &SchemaBlock,
    plan: &crate::provider::v_::PlanResult,
) -> Result<(serde_json::Value, Vec<Vec<String>>), anyhow::Error> {
    let planned = rmpv::decode::read_value(&mut &plan.planned_state[..]).context("Error decoding planned state")?;
    let mut unknown = Vec::new();
    let mut state =
        msgpack_to_json_unknowns(
            planned,
            &mut Vec::new(),
            &mut unknown,
        ).context("Error converting planned state to json")?;
    normalize_legacy_block(block, &mut state);
    return Ok((state, unknown));
}

pub struct Provider {
    p: ProviderInner,
}

impl Provider {
    async fn apply_change(
        &self,
        resource_type: &str,
        prior_mp: Vec<u8>,
        plan: crate::provider::v_::PlanResult,
        config_mp: Vec<u8>,
    ) -> Result<ResourceState, anyhow::Error> {
        let res = self.p.apply(resource_type, prior_mp, plan.planned_state, config_mp, plan.planned_private).await?;
        let current_version = self.p.get_resource_schema_version(resource_type)?;
        let block = self.p.get_resource_schema(resource_type)?;
        let state = state_from_msgpack(&block, &res.state.state, res.state.private, current_version);
        let Some(error) = res.error else {
            return state;
        };
        let (state, error) = match state {
            Ok(s) if s.state.is_null() => (None, error),
            Ok(s) => (Some(s), error),
            Err(e) => (None, error.context(format!("Additionally, decoding the returned state failed: {:#}", e))),
        };
        return Err(anyhow::Error::new(ApplyFailed {
            resource_type: resource_type.to_string(),
            state: state,
            error: error,
        }));
    }

    fn block_for(&self, type_: &str) -> Result<SchemaBlock, anyhow::Error> {
        if let Some(ds) = type_.strip_prefix(DATA_SOURCE_PREFIX) {
            return self.p.get_datasource_schema(ds);
        }
        if let Some(ephemeral) = type_.strip_prefix(EPHEMERAL_PREFIX) {
            return self.p.get_ephemeral_schema(ephemeral);
        }
        return self.p.get_resource_schema(type_);
    }

    pub async fn close(&self, type_: &str, private: Vec<u8>) -> Result<(), anyhow::Error> {
        return self.p.close_ephemeral(ephemeral_type(type_)?, private).await;
    }

    pub async fn create(&self, type_: &str, input: Params) -> Result<ResourceState, anyhow::Error> {
        if let Some(datasource_type) = type_.strip_prefix(DATA_SOURCE_PREFIX) {
            let block = self.p.get_datasource_schema(datasource_type)?;
            check_schema(
                &single_schemask(
                    "Params",
                    block_to_schemask_record(&block.attrs, &block.blocks, &block.description, false)?,
                ),
                &serde_json::Value::Object(input.0.clone()),
            )?;
            let mut config_mp = Vec::new();
            encode_block(&block.attrs, &block.blocks, &input.0, &[], &mut Vec::new(), &mut config_mp)?;
            let state_mp = self.p.read_datasource(datasource_type, config_mp).await?;

            // Datasources are not versioned or upgraded.
            return Ok(state_from_msgpack(&block, &state_mp, vec![], 0)?);
        }
        let (plan, prior_mp, config_mp) = self.plan_create_inner(type_, &input, &[]).await?;
        return self.apply_change(type_, prior_mp, plan, config_mp).await;
    }

    pub async fn delete(&self, resource_type: &str, state: ResourceState) -> Result<(), anyhow::Error> {
        let state = self.maybe_upgrade_state(resource_type, state).await?;
        check_schema(&self.state_schemask(resource_type)?, &state.state)?;
        let prior_mp = state_to_msgpack(&state)?;
        let null_mp = null_msgpack();
        let plan =
            self.p.plan(&resource_type, prior_mp.clone(), null_mp.clone(), null_mp.clone(), state.private).await?;
        self.apply_change(&resource_type, prior_mp, plan, null_mp).await?;
        return Ok(());
    }

    pub async fn import(&self, resource_type: &str, id: &str) -> Result<ResourceState, anyhow::Error> {
        // Import typically only seeds the id; Terraform always follows it with a read to
        // populate the rest of the state.
        let imported = self.p.import(resource_type, id).await?;
        let new = self.p.read(resource_type, imported.state, imported.private).await?;
        let current_version = self.p.get_resource_schema_version(resource_type)?;
        let block = self.p.get_resource_schema(resource_type)?;
        let state = state_from_msgpack(&block, &new.state, new.private, current_version)?;
        if state.state.is_null() {
            return Err(anyhow::anyhow!("Resource [{}] with id [{}] not found", resource_type, id));
        }
        return Ok(state);
    }

    pub fn list_datasource_types(&self) -> Vec<String> {
        return self.p.list_datasource_types();
    }

    pub fn list_ephemeral_types(&self) -> Vec<String> {
        return self.p.list_ephemeral_types();
    }

    pub fn list_resource_types(&self) -> Vec<String> {
        return self.p.list_resource_types();
    }

    async fn maybe_upgrade_state(
        &self,
        resource_type: &str,
        state: ResourceState,
    ) -> Result<ResourceState, anyhow::Error> {
        let current_version = self.p.get_resource_schema_version(resource_type)?;
        if state.schema_version < current_version {
            let raw_json = serde_json::to_vec(&state.state).context("Error serializing state for upgrade")?;
            let upgraded_mp = self.p.upgrade_resource_state(resource_type, state.schema_version, raw_json).await?;
            let block = self.p.get_resource_schema(resource_type)?;
            return Ok(state_from_msgpack(&block, &upgraded_mp, state.private, current_version)?);
        }
        return Ok(state);
    }

    pub async fn modify(
        &self,
        resource_type: &str,
        state: ResourceState,
        params: Params,
    ) -> Result<ResourceState, anyhow::Error> {
        let (plan, prior_mp, config_mp, _state) = self.plan_modify_inner(resource_type, state, params, &[]).await?;
        if !plan.requires_replace.is_empty() {
            return Err(anyhow::Error::new(RequiresReplace {
                resource_type: resource_type.to_string(),
                paths: plan.requires_replace,
            }));
        }
        return self.apply_change(resource_type, prior_mp, plan, config_mp).await;
    }

    pub async fn open(&self, type_: &str, params: Params) -> Result<Opened, anyhow::Error> {
        let block = self.p.get_ephemeral_schema(ephemeral_type(type_)?)?;
        check_schema(&self.params_schemask(type_)?, &serde_json::Value::Object(params.0.clone()))?;
        let mut config_mp = Vec::new();
        encode_block(&block.attrs, &block.blocks, &params.0, &[], &mut Vec::new(), &mut config_mp)?;
        let opened = self.p.open_ephemeral(ephemeral_type(type_)?, config_mp).await?;
        return Ok(Opened {
            result: state_from_msgpack(&block, &opened.result, vec![], 0)?.state,
            private: opened.private,
            renew_at: opened.renew_at,
        });
    }

    pub fn params_schemask(&self, resource_type: &str) -> Result<SchemaskV1, anyhow::Error> {
        let block = self.block_for(resource_type)?;
        return Ok(
            single_schemask(
                "Params",
                block_to_schemask_record(&block.attrs, &block.blocks, &block.description, false)?,
            ),
        );
    }

    pub async fn plan_create(
        &self,
        type_: &str,
        params: Params,
        unknown: &[Vec<String>],
    ) -> Result<Plan, anyhow::Error> {
        if type_.starts_with(DATA_SOURCE_PREFIX) {
            if !unknown.is_empty() {
                return Ok(Plan {
                    changed: true,
                    requires_replace: vec![],
                    state: serde_json::Value::Null,
                    unknown: vec![vec![]],
                });
            }
            let state = self.create(type_, params).await?;
            return Ok(Plan {
                changed: true,
                requires_replace: vec![],
                state: state.state,
                unknown: vec![],
            });
        }
        let (plan, _, _) = self.plan_create_inner(type_, &params, unknown).await?;
        let block = self.p.get_resource_schema(type_)?;
        let (state, planned_unknown) = planned_state(&block, &plan)?;
        return Ok(Plan {
            changed: true,
            requires_replace: plan.requires_replace,
            state: state,
            unknown: planned_unknown,
        });
    }

    async fn plan_create_inner(
        &self,
        type_: &str,
        input: &Params,
        unknown: &[Vec<String>],
    ) -> Result<(crate::provider::v_::PlanResult, Vec<u8>, Vec<u8>), anyhow::Error> {
        if unknown.is_empty() {
            check_schema(&self.params_schemask(type_)?, &serde_json::Value::Object(input.0.clone()))?;
        }
        let block = self.p.get_resource_schema(type_)?;
        let mut config_mp = Vec::new();
        encode_block(&block.attrs, &block.blocks, &input.0, unknown, &mut Vec::new(), &mut config_mp)?;
        let proposed = proposed_new_block(&block.attrs, &block.blocks, None, &input.0, unknown, &mut Vec::new());
        let mut proposed_mp = Vec::new();
        encode_block(&block.attrs, &block.blocks, &proposed, unknown, &mut Vec::new(), &mut proposed_mp)?;
        let prior_mp = null_msgpack();
        let plan = self.p.plan(type_, prior_mp.clone(), proposed_mp, config_mp.clone(), vec![]).await?;
        return Ok((plan, prior_mp, config_mp));
    }

    pub async fn plan_modify(
        &self,
        resource_type: &str,
        state: ResourceState,
        params: Params,
        unknown: &[Vec<String>],
    ) -> Result<Plan, anyhow::Error> {
        let (plan, _, _, state) = self.plan_modify_inner(resource_type, state, params, unknown).await?;
        let block = self.p.get_resource_schema(resource_type)?;
        let (planned, planned_unknown) = planned_state(&block, &plan)?;
        return Ok(Plan {
            changed: !planned_unknown.is_empty() || planned != state.state,
            requires_replace: plan.requires_replace,
            state: planned,
            unknown: planned_unknown,
        });
    }

    async fn plan_modify_inner(
        &self,
        resource_type: &str,
        state: ResourceState,
        params: Params,
        unknown: &[Vec<String>],
    ) -> Result<(crate::provider::v_::PlanResult, Vec<u8>, Vec<u8>, ResourceState), anyhow::Error> {
        let state = self.maybe_upgrade_state(resource_type, state).await?;
        check_schema(&self.state_schemask(resource_type)?, &state.state)?;
        if unknown.is_empty() {
            check_schema(&self.params_schemask(resource_type)?, &serde_json::Value::Object(params.0.clone()))?;
        }
        let block = self.p.get_resource_schema(resource_type)?;
        let prior_mp = state_to_msgpack(&state)?;

        // `params` is the complete config.  Follow Terraform's proposed-new-state rule:
        // each attribute takes the config value, except that a null config value for a
        // computed attribute takes the prior value.  Non-computed attributes omitted from
        // params are therefore null in both config and proposed_new_state.
        //
        // Pure-computed attributes are an intentional exception: they are sent as the
        // unknown sentinel so the provider knows to recompute them.  Copying the prior
        // value would tell the provider "this attr won't change" and suppress the update.
        let prior_map = match &state.state {
            serde_json::Value::Object(m) => Some(m),
            _ => None,
        };
        let proposed =
            proposed_new_block(&block.attrs, &block.blocks, prior_map, &params.0, unknown, &mut Vec::new());
        let mut config_mp = Vec::new();
        encode_block(&block.attrs, &block.blocks, &params.0, unknown, &mut Vec::new(), &mut config_mp)?;
        let mut proposed_mp = Vec::new();
        encode_block(&block.attrs, &block.blocks, &proposed, unknown, &mut Vec::new(), &mut proposed_mp)?;
        let plan =
            self
                .p
                .plan(&resource_type, prior_mp.clone(), proposed_mp, config_mp.clone(), state.private.clone())
                .await?;
        return Ok((plan, prior_mp, config_mp, state));
    }

    /// OS pid of the provider process.  It is killed when this `Provider` is dropped.
    pub fn process_id(&self) -> u32 {
        return self.p.process_id();
    }

    pub fn provider_schemask(&self) -> Result<SchemaskV1, anyhow::Error> {
        let block = self.p.get_provider_schema();
        return Ok(
            single_schemask(
                "Params",
                block_to_schemask_record(&block.attrs, &block.blocks, &block.description, false)?,
            ),
        );
    }

    pub async fn refresh(&self, resource_type: &str, state: ResourceState) -> Result<ResourceState, anyhow::Error> {
        let state = self.maybe_upgrade_state(resource_type, state).await?;
        check_schema(&self.state_schemask(resource_type)?, &state.state)?;
        let current_mp = state_to_msgpack(&state)?;
        let new = self.p.read(resource_type, current_mp, state.private).await?;
        let current_version = self.p.get_resource_schema_version(resource_type)?;
        let block = self.p.get_resource_schema(resource_type)?;
        return Ok(state_from_msgpack(&block, &new.state, new.private, current_version)?);
    }

    pub async fn renew(&self, type_: &str, private: Vec<u8>) -> Result<Renewed, anyhow::Error> {
        let renewed = self.p.renew_ephemeral(ephemeral_type(type_)?, private).await?;
        return Ok(Renewed {
            private: renewed.private,
            renew_at: renewed.renew_at,
        });
    }

    pub fn state_schemask(&self, resource_type: &str) -> Result<SchemaskV1, anyhow::Error> {
        let block = self.block_for(resource_type)?;
        return Ok(
            single_schemask(
                "State",
                block_to_schemask_record(&block.attrs, &block.blocks, &block.description, true)?,
            ),
        );
    }
}

#[derive(Debug, Clone)]
pub struct ProviderLog {
    pub engine: String,
    pub fields: serde_json::Map<String, serde_json::Value>,
    pub level: LogLevel,
    pub message: String,
}

impl ProviderLog {
    pub fn resource(&self) -> Option<&str> {
        return self.fields.get("tf_resource_type").and_then(|v| v.as_str());
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Renewed {
    #[serde(with = "base64_bytes")]
    pub private: Vec<u8>,
    pub renew_at: Option<std::time::SystemTime>,
}

#[derive(Debug, Clone)]
pub struct RequiresReplace {
    pub paths: Vec<Vec<String>>,
    pub resource_type: String,
}

impl std::error::Error for RequiresReplace { }

impl std::fmt::Display for RequiresReplace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let paths: Vec<String> = self.paths.iter().map(|p| p.join(".")).collect();
        return write!(
            f,
            "One or more changed parameters ({}) require resource [{}] to be deleted and recreated, cannot modify",
            paths.join(", "),
            self.resource_type
        );
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ResourceState {
    /// Opaque provider-private data (e.g. framework timeouts).  Must be round-tripped
    /// unchanged; providers that rely on it misbehave if it is dropped.
    #[serde(default, with = "base64_bytes")]
    pub private: Vec<u8>,
    pub schema_version: i64,
    pub state: serde_json::Value,
}

fn single_schemask(name: &str, maskoid: Maskoid) -> SchemaskV1 {
    let mut bindings = BTreeMap::new();
    bindings.insert(name.to_string(), maskoid);
    return SchemaskV1 {
        bindings: bindings,
        default: Some(name.to_string()),
    };
}

fn state_from_msgpack(
    block: &SchemaBlock,
    new_state_mp: &[u8],
    private: Vec<u8>,
    schema_version: i64,
) -> Result<ResourceState, anyhow::Error> {
    if new_state_mp.is_empty() {
        return Ok(ResourceState {
            state: serde_json::Value::Null,
            schema_version: schema_version,
            private: private,
        });
    }
    let mut rd = &new_state_mp[..];
    let mut state =
        msgpack_to_json(
            rmpv::decode::read_value(&mut rd).context("Error decoding resource state")?,
        ).context("Error converting resource state messagepack to json")?;
    normalize_legacy_block(block, &mut state);
    return Ok(ResourceState {
        state: state,
        schema_version: schema_version,
        private: private,
    });
}

fn state_to_msgpack(state: &ResourceState) -> Result<Vec<u8>, anyhow::Error> {
    let mut buf = Vec::new();
    json_to_msgpack_unknowns(&state.state, &[], &mut Vec::new(), &mut buf)?;
    return Ok(buf);
}
