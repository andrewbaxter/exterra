use {
    anyhow::{
        Result,
        bail,
    },
    rmp::encode::{
        write_array_len,
        write_bool,
        write_f64,
        write_map_len,
        write_nil,
        write_sint,
        write_str,
        write_uint,
    },
    serde_json::Value,
};

/// Encode a cty object value for a block (or nested attribute object) as msgpack.
///
/// Attributes absent from `values` are nil, except that pure-computed attributes
/// are emitted as the cty unknown sentinel when `use_unknown_for_computed` is set,
/// so the provider knows to fill them in.  Absent nested blocks are encoded the
/// way Terraform encodes an absent block: nil for `Single`, an all-null object for
/// `Group`, and an empty collection for `List`/`Set`/`Map`.
pub(crate) fn encode_block(
    attrs: &[SchemaAttr],
    blocks: &[SchemaNestedBlock],
    values: &serde_json::Map<String, Value>,
    unknown: &[Vec<String>],
    path: &mut Vec<String>,
    buf: &mut Vec<u8>,
) -> Result<()> {
    /// Encode the value of a nested block or nested attribute according to its nesting
    /// mode.  `value` is `None` (or null) when the user did not supply it.
    fn encode_nested(
        attrs: &[SchemaAttr],
        blocks: &[SchemaNestedBlock],
        nesting: SchemaNesting,
        name: &str,
        value: Option<&Value>,
        unknown: &[Vec<String>],
        path: &mut Vec<String>,
        buf: &mut Vec<u8>,
    ) -> Result<()> {
        if is_unknown(unknown, path) {
            write_unknown(buf);
            return Ok(());
        }
        let value = match value {
            Some(Value::Null) | None => None,
            Some(v) => Some(v),
        };
        match nesting {
            SchemaNesting::Single => {
                match value {
                    Some(Value::Object(obj)) => {
                        encode_block(attrs, blocks, obj, unknown, path, buf)?;
                    },
                    Some(other) => bail!("Nested [{}] must be an object, got {}", name, other),
                    None => write_nil(buf)?,
                }
            },
            SchemaNesting::Group => {
                match value {
                    Some(Value::Object(obj)) => {
                        encode_block(attrs, blocks, obj, unknown, path, buf)?;
                    },
                    Some(other) => bail!("Nested [{}] must be an object, got {}", name, other),
                    None => {
                        encode_block(attrs, blocks, &serde_json::Map::new(), unknown, path, buf)?;
                    },
                }
            },
            SchemaNesting::List | SchemaNesting::Set => {
                match value {
                    Some(Value::Array(items)) => {
                        write_array_len(buf, items.len() as u32)?;
                        for (i, item) in items.iter().enumerate() {
                            path.push(i.to_string());
                            let r = match item {
                                Value::Object(obj) => encode_block(attrs, blocks, obj, unknown, path, buf),
                                Value::Null if is_unknown(unknown, path) => {
                                    write_unknown(buf);
                                    Ok(())
                                },
                                other => bail!("Elements of nested [{}] must be objects, got {}", name, other),
                            };
                            path.pop();
                            r?;
                        }
                    },
                    Some(other) => bail!("Nested [{}] must be an array, got {}", name, other),
                    None => {
                        write_array_len(buf, 0)?;
                    },
                }
            },
            SchemaNesting::Map => {
                match value {
                    Some(Value::Object(entries)) => {
                        write_map_len(buf, entries.len() as u32)?;
                        for (k, item) in entries {
                            write_str(buf, k)?;
                            path.push(k.clone());
                            let r = match item {
                                Value::Object(obj) => encode_block(attrs, blocks, obj, unknown, path, buf),
                                Value::Null if is_unknown(unknown, path) => {
                                    write_unknown(buf);
                                    Ok(())
                                },
                                other => bail!("Values of nested map [{}] must be objects, got {}", name, other),
                            };
                            path.pop();
                            r?;
                        }
                    },
                    Some(other) => bail!("Nested [{}] must be an object (map), got {}", name, other),
                    None => {
                        write_map_len(buf, 0)?;
                    },
                }
            },
        }
        return Ok(());
    }

    write_map_len(buf, (attrs.len() + blocks.len()) as u32)?;
    for attr in attrs {
        write_str(buf, &attr.name)?;
        path.push(attr.name.clone());
        let r = if is_unknown(unknown, path) {
            write_unknown(buf);
            Ok(())
        } else {
            match values.get(&attr.name) {
                Some(v) if !v.is_null() => match &attr.type_ {
                    SchemaAttrType::Cty(_) => json_to_msgpack_unknowns(v, unknown, path, buf),
                    SchemaAttrType::Nested(nested) => {
                        encode_nested(&nested.attrs, &[], nested.nesting, &attr.name, Some(v), unknown, path, buf)
                    },
                },
                _ => {
                    write_nil(buf)?;
                    Ok(())
                },
            }
        };
        path.pop();
        r?;
    }
    for block in blocks {
        write_str(buf, &block.name)?;
        path.push(block.name.clone());
        let r =
            encode_nested(
                &block.block.attrs,
                &block.block.blocks,
                block.nesting,
                &block.name,
                values.get(&block.name),
                unknown,
                path,
                buf,
            );
        path.pop();
        r?;
    }
    return Ok(());
}

fn is_unknown(unknown: &[Vec<String>], path: &[String]) -> bool {
    return unknown.iter().any(|u| u == path);
}

pub(crate) fn json_to_msgpack_unknowns(
    value: &Value,
    unknown: &[Vec<String>],
    path: &mut Vec<String>,
    buf: &mut Vec<u8>,
) -> Result<()> {
    if is_unknown(unknown, path) {
        write_unknown(buf);
        return Ok(());
    }
    match value {
        Value::Null => write_nil(buf)?,
        Value::Bool(b) => write_bool(buf, *b)?,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                write_sint(buf, i)?;
            } else if let Some(u) = n.as_u64() {
                write_uint(buf, u)?;
            } else if let Some(f) = n.as_f64() {
                write_f64(buf, f)?;
            } else {
                write_nil(buf)?;
            }
        },
        Value::String(s) => write_str(buf, s)?,
        Value::Array(arr) => {
            write_array_len(buf, arr.len() as u32)?;
            for (i, v) in arr.iter().enumerate() {
                path.push(i.to_string());
                let r = json_to_msgpack_unknowns(v, unknown, path, buf);
                path.pop();
                r?;
            }
        },
        Value::Object(map) => {
            write_map_len(buf, map.len() as u32)?;
            for (k, v) in map {
                write_str(buf, k)?;
                path.push(k.clone());
                let r = json_to_msgpack_unknowns(v, unknown, path, buf);
                path.pop();
                r?;
            }
        },
    }
    return Ok(());
}

pub(crate) fn msgpack_to_json(val: rmpv::Value) -> Result<Value> {
    return msgpack_to_json_unknowns(val, &mut Vec::new(), &mut Vec::new());
}

pub(crate) fn msgpack_to_json_unknowns(
    val: rmpv::Value,
    path: &mut Vec<String>,
    unknown: &mut Vec<Vec<String>>,
) -> Result<Value> {
    match val {
        rmpv::Value::Nil => return Ok(Value::Null),
        rmpv::Value::Boolean(b) => return Ok(Value::Bool(b)),
        rmpv::Value::Integer(i) => {
            if let Some(n) = i.as_i64() {
                return Ok(Value::Number(n.into()));
            } else if let Some(n) = i.as_u64() {
                return Ok(Value::Number(n.into()));
            } else {
                bail!("msgpack integer out of JSON range")
            }
        },
        rmpv::Value::F32(f) => {
            let f = f as f64;
            return Ok(serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null));
        },
        rmpv::Value::F64(f) => {
            return Ok(serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null));
        },
        rmpv::Value::String(s) => {
            return Ok(
                Value::String(s.into_str().ok_or_else(|| anyhow::anyhow!("msgpack string is not valid UTF-8"))?),
            );
        },
        rmpv::Value::Binary(b) => {
            return Ok(Value::String(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &b)));
        },
        rmpv::Value::Array(arr) => {
            let mut items = Vec::with_capacity(arr.len());
            for (i, item) in arr.into_iter().enumerate() {
                path.push(i.to_string());
                let r = msgpack_to_json_unknowns(item, path, unknown);
                path.pop();
                items.push(r?);
            }
            return Ok(Value::Array(items));
        },
        rmpv::Value::Map(pairs) => {
            let mut map = serde_json::Map::new();
            for (k, v) in pairs {
                let key = match k {
                    rmpv::Value::String(s) => s
                        .into_str()
                        .ok_or_else(|| anyhow::anyhow!("msgpack map key is not valid UTF-8"))?,
                    other => bail!("msgpack map key is not a string: {:?}", other),
                };
                path.push(key.clone());
                let r = msgpack_to_json_unknowns(v, path, unknown);
                path.pop();
                map.insert(key, r?);
            }
            return Ok(Value::Object(map));
        },
        rmpv::Value::Ext(_, _) => {
            unknown.push(path.clone());
            return Ok(Value::Null);
        },
    }
}

pub(crate) fn normalize_legacy_block(block: &SchemaBlock, value: &mut Value) {
    let Value::Object(obj) = value else {
        return;
    };
    for nested in &block.blocks {
        let v = obj.entry(nested.name.clone()).or_insert(Value::Null);
        match nested.nesting {
            SchemaNesting::Single => normalize_legacy_block(&nested.block, v),
            SchemaNesting::Group => {
                if v.is_null() {
                    fn empty_block(block: &SchemaBlock) -> Value {
                        let mut out = serde_json::Map::new();
                        for attr in &block.attrs {
                            out.insert(attr.name.clone(), Value::Null);
                        }
                        for nested in &block.blocks {
                            let v = match nested.nesting {
                                SchemaNesting::Single => Value::Null,
                                SchemaNesting::Group => empty_block(&nested.block),
                                SchemaNesting::List | SchemaNesting::Set => Value::Array(vec![]),
                                SchemaNesting::Map => Value::Object(serde_json::Map::new()),
                            };
                            out.insert(nested.name.clone(), v);
                        }
                        return Value::Object(out);
                    }

                    *v = empty_block(&nested.block);
                } else {
                    normalize_legacy_block(&nested.block, v);
                }
            },
            SchemaNesting::List | SchemaNesting::Set => {
                match v {
                    Value::Array(items) => {
                        for item in items {
                            normalize_legacy_block(&nested.block, item);
                        }
                    },
                    _ => *v = Value::Array(vec![]),
                }
            },
            SchemaNesting::Map => { },
        }
    }
}

/// Encode msgpack null (nil).
pub fn null_msgpack() -> Vec<u8> {
    return vec![0xC0];
}

/// Compute Terraform's "proposed new state" for a block: for each attribute take
/// the config value, except that a null config value for a computed attribute
/// takes the prior value.  Pure-computed attributes are left null so that
/// `encode_block` can turn them into the unknown sentinel.  Nested blocks and
/// nested attributes recurse, pairing prior and config elements by index (lists of
/// equal length) or key (maps); sets and lists of differing length take the config
/// as-is.
pub(crate) fn proposed_new_block(
    attrs: &[SchemaAttr],
    blocks: &[SchemaNestedBlock],
    prior: Option<&serde_json::Map<String, Value>>,
    config: &serde_json::Map<String, Value>,
    unknown: &[Vec<String>],
    path: &mut Vec<String>,
) -> serde_json::Map<String, Value> {
    fn proposed_new_nested(
        attrs: &[SchemaAttr],
        blocks: &[SchemaNestedBlock],
        nesting: SchemaNesting,
        prior: Option<&Value>,
        config: &Value,
        unknown: &[Vec<String>],
        path: &mut Vec<String>,
    ) -> Value {
        match nesting {
            SchemaNesting::Single | SchemaNesting::Group => {
                match (prior, config) {
                    (Some(Value::Object(p)), Value::Object(c)) => {
                        return Value::Object(proposed_new_block(attrs, blocks, Some(p), c, unknown, path));
                    },
                    (_, Value::Object(c)) => {
                        return Value::Object(proposed_new_block(attrs, blocks, None, c, unknown, path));
                    },
                    _ => return config.clone(),
                }
            },
            SchemaNesting::List => {
                match (prior, config) {
                    (Some(Value::Array(p)), Value::Array(c)) if p.len() == c.len() => {
                        let mut out = Vec::new();
                        for (i, (pe, ce)) in p.iter().zip(c.iter()).enumerate() {
                            match (pe, ce) {
                                (Value::Object(po), Value::Object(co)) => {
                                    path.push(i.to_string());
                                    let v = proposed_new_block(attrs, blocks, Some(po), co, unknown, path);
                                    path.pop();
                                    out.push(Value::Object(v));
                                },
                                _ => out.push(ce.clone()),
                            }
                        }
                        return Value::Array(out);
                    },
                    _ => return config.clone(),
                }
            },
            SchemaNesting::Set => {
                return config.clone();
            },
            SchemaNesting::Map => {
                match (prior, config) {
                    (Some(Value::Object(p)), Value::Object(c)) => {
                        let mut out = serde_json::Map::new();
                        for (k, ce) in c {
                            match (p.get(k), ce) {
                                (Some(Value::Object(po)), Value::Object(co)) => {
                                    path.push(k.clone());
                                    let v = proposed_new_block(attrs, blocks, Some(po), co, unknown, path);
                                    path.pop();
                                    out.insert(k.clone(), Value::Object(v));
                                },
                                _ => {
                                    out.insert(k.clone(), ce.clone());
                                },
                            }
                        }
                        return Value::Object(out);
                    },
                    _ => return config.clone(),
                }
            },
        }
    }

    let mut out = serde_json::Map::new();
    for attr in attrs {
        path.push(attr.name.clone());
        let set = is_unknown(unknown, path);
        let config_v = config.get(&attr.name).filter(|v| set || !v.is_null());
        let prior_v = prior.and_then(|p| p.get(&attr.name)).filter(|v| !v.is_null());
        let v = match config_v {
            None => {
                if attr.computed {
                    prior_v.cloned()
                } else {
                    None
                }
            },
            Some(cv) => {
                match &attr.type_ {
                    SchemaAttrType::Cty(_) => Some(cv.clone()),
                    SchemaAttrType::Nested(nested) => {
                        Some(proposed_new_nested(&nested.attrs, &[], nested.nesting, prior_v, cv, unknown, path))
                    },
                }
            },
        };
        path.pop();
        if let Some(v) = v {
            out.insert(attr.name.clone(), v);
        }
    }
    for block in blocks {
        path.push(block.name.clone());
        let set = is_unknown(unknown, path);
        let config_v = config.get(&block.name).filter(|v| set || !v.is_null());
        let prior_v = prior.and_then(|p| p.get(&block.name)).filter(|v| !v.is_null());
        if let Some(cv) = config_v {
            out.insert(
                block.name.clone(),
                proposed_new_nested(
                    &block.block.attrs,
                    &block.block.blocks,
                    block.nesting,
                    prior_v,
                    cv,
                    unknown,
                    path,
                ),
            );
        }
        path.pop();
    }
    return out;
}

#[derive(Debug, Clone)]
pub struct SchemaAttr {
    pub computed: bool,
    pub deprecated: bool,
    pub deprecation_message: String,
    pub description: String,
    pub name: String,
    pub optional: bool,
    pub required: bool,
    pub sensitive: bool,
    pub type_: SchemaAttrType,
    pub write_only: bool,
}

#[derive(Debug, Clone)]
pub enum SchemaAttrType {
    Cty(SchemaAttrTypeCty),
    Nested(SchemaAttrTypeNested),
}

/// A cty type, as the JSON type encoding sent by the provider (e.g. `"string"` or
/// `["list","string"]`).
#[derive(Debug, Clone)]
pub struct SchemaAttrTypeCty {
    pub type_json: Vec<u8>,
}

/// A protocol 6 nested attribute: an object (or collection of objects) whose
/// fields have their own required/optional/computed flags.
#[derive(Debug, Clone)]
pub struct SchemaAttrTypeNested {
    pub attrs: Vec<SchemaAttr>,
    pub nesting: SchemaNesting,
}

#[derive(Debug, Clone, Default)]
pub struct SchemaBlock {
    pub attrs: Vec<SchemaAttr>,
    pub blocks: Vec<SchemaNestedBlock>,
    pub deprecated: bool,
    pub deprecation_message: String,
    pub description: String,
}

/// A nested block (SDKv2 style `block_types`).  In values the block appears as an
/// attribute named `name` whose shape is determined by `nesting`.
#[derive(Debug, Clone)]
pub struct SchemaNestedBlock {
    pub block: SchemaBlock,
    pub max_items: i64,
    pub min_items: i64,
    pub name: String,
    pub nesting: SchemaNesting,
}

/// How a nested block or nested attribute object is wrapped in its parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaNesting {
    /// A single object, never null; absent means an object with all-null attributes.
    /// Only valid for nested blocks.
    Group,
    /// A list of objects, empty when absent.
    List,
    /// A string-keyed map of objects, empty when absent.
    Map,
    /// A set of objects, empty when absent.
    Set,
    /// A single object, null when absent.
    Single,
}

fn write_unknown(buf: &mut Vec<u8>) {
    buf.extend_from_slice(&[0xD4, 0x00, 0x00]);
}
