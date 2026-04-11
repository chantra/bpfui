//! BTF-aware decoded map entry representations.

use std::collections::BTreeMap;

use crate::{
    Btf, BtfComposite, BtfEnum, BtfEnum64, BtfKind, BtfType, BtfTypeData, Error, Map, MapEntries,
    MapEntry, MapEntryValue, MapId, Result,
};

const POINTER_SIZE: usize = 8;

/// A decoded read-only snapshot of map entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedMapEntries {
    /// The map identifier used to load these entries.
    pub map_id: MapId,
    /// The map type label.
    pub map_type: crate::BpfType,
    /// The raw entry snapshot used as the decode source.
    pub raw_entries: MapEntries,
    /// The decoded entries.
    pub entries: Vec<DecodedMapEntry>,
}

/// One decoded key/value pair from a map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedMapEntry {
    /// The decoded key tree.
    pub key: DecodedValue,
    /// The decoded value tree.
    pub value: DecodedValue,
}

/// A decoded BTF-aware value tree for map keys or values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodedValue {
    /// A scalar integer-like value.
    Scalar(DecodedScalar),
    /// An enum value with optional symbolic label.
    Enum(DecodedEnum),
    /// A pointer value that is not dereferenced.
    Pointer(DecodedPointer),
    /// A fixed-length array.
    Array(DecodedArray),
    /// A decoded struct.
    Struct(DecodedComposite),
    /// A decoded union.
    Union(DecodedComposite),
    /// A decoded named data section such as `.rodata`.
    Datasec(DecodedDatasec),
    /// One value per CPU for per-cpu maps.
    PerCpu(Vec<DecodedValue>),
    /// A raw bytes fallback when decoding is unavailable.
    Bytes(DecodedBytes),
}

/// A decoded scalar value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedScalar {
    /// The best-effort type label.
    pub ty: String,
    /// The best-effort display value.
    pub value: String,
}

/// A decoded enum value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedEnum {
    /// The enum type label.
    pub ty: String,
    /// The raw numeric value.
    pub raw_value: String,
    /// The symbolic variant name when one matches.
    pub variant: Option<String>,
}

/// A decoded pointer value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedPointer {
    /// The pointer type label.
    pub ty: String,
    /// The raw pointer bytes rendered as a value.
    pub value: String,
}

/// A decoded fixed-length array.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedArray {
    /// The best-effort array type label.
    pub ty: String,
    /// The decoded array elements.
    pub elements: Vec<DecodedValue>,
}

/// A decoded struct or union.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedComposite {
    /// The composite type label.
    pub ty: String,
    /// The decoded members.
    pub fields: Vec<DecodedField>,
}

/// A decoded BTF data section such as `.rodata`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedDatasec {
    /// The section name.
    pub name: String,
    /// The decoded named variables in declaration order.
    pub fields: Vec<DecodedField>,
}

/// A decoded struct or union field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedField {
    /// The field name when present.
    pub name: Option<String>,
    /// The decoded field value.
    pub value: DecodedValue,
}

/// A raw-bytes fallback for unsupported decoded values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedBytes {
    /// The best-effort type label.
    pub ty: Option<String>,
    /// The original raw bytes.
    pub bytes: Vec<u8>,
}

/// Decodes loaded raw map entries into BTF-aware key and value trees.
pub fn decode_map_entries(
    map: &Map,
    btf: &Btf,
    raw_entries: MapEntries,
) -> Result<DecodedMapEntries> {
    let parsed_types = btf
        .parsed_types
        .as_ref()
        .ok_or_else(|| Error::Query("BTF parsed types are unavailable for map decoding".into()))?;
    let types_by_id: BTreeMap<u32, &BtfType> =
        parsed_types.iter().map(|item| (item.id, item)).collect();

    let value_type_id = map
        .btf_value_type_id
        .or_else(|| infer_btf_value_type_id(parsed_types, map))
        .ok_or_else(|| Error::Query("map BTF value type information is unavailable".into()))?;

    let entries = raw_entries
        .entries
        .iter()
        .map(|entry| decode_entry(map, &types_by_id, map.btf_key_type_id, value_type_id, entry))
        .collect::<Result<Vec<_>>>()?;

    Ok(DecodedMapEntries {
        map_id: raw_entries.map_id,
        map_type: raw_entries.map_type.clone(),
        raw_entries,
        entries,
    })
}

fn infer_btf_value_type_id(types: &[BtfType], map: &Map) -> Option<u32> {
    let datasecs = types
        .iter()
        .filter(|item| item.kind == BtfKind::Datasec)
        .collect::<Vec<_>>();

    if datasecs.len() == 1 {
        return Some(datasecs[0].id);
    }

    let map_name = map.name.as_str();
    datasecs
        .iter()
        .find(|item| {
            item.name.as_deref() == Some(map_name)
                || item.name.as_deref().is_some_and(|name| {
                    name.trim_start_matches('.') == map_name.trim_start_matches('.')
                })
        })
        .map(|item| item.id)
        .or_else(|| {
            datasecs
                .iter()
                .find(|item| matches!(item.name.as_deref(), Some(".rodata" | ".data" | ".bss")))
                .map(|item| item.id)
        })
}

fn decode_entry(
    map: &Map,
    types_by_id: &BTreeMap<u32, &BtfType>,
    key_type_id: Option<u32>,
    value_type_id: u32,
    entry: &MapEntry,
) -> Result<DecodedMapEntry> {
    let key = decode_map_key(map, types_by_id, key_type_id, &entry.key)?;
    let value = match &entry.value {
        MapEntryValue::Bytes(bytes) => decode_map_value(map, types_by_id, value_type_id, bytes)?,
        MapEntryValue::PerCpu(values) => DecodedValue::PerCpu(
            values
                .iter()
                .map(|value| decode_map_value(map, types_by_id, value_type_id, value))
                .collect::<Result<Vec<_>>>()?,
        ),
    };

    Ok(DecodedMapEntry { key, value })
}

fn decode_map_key(
    map: &Map,
    types_by_id: &BTreeMap<u32, &BtfType>,
    key_type_id: Option<u32>,
    bytes: &[u8],
) -> Result<DecodedValue> {
    let Some(key_type_id) = key_type_id else {
        return Ok(fallback_bytes(None, bytes));
    };

    if is_lpm_trie_map(map) && bytes.len() >= 4 {
        let prefix = u32::from_le_bytes(bytes[0..4].try_into().expect("slice length checked"));
        let data = decode_type(types_by_id, key_type_id, &bytes[4..], None);
        return Ok(DecodedValue::Struct(DecodedComposite {
            ty: "struct bpf_lpm_trie_key".into(),
            fields: vec![
                DecodedField {
                    name: Some("prefixlen".into()),
                    value: DecodedValue::Scalar(DecodedScalar {
                        ty: "__u32".into(),
                        value: prefix.to_string(),
                    }),
                },
                DecodedField {
                    name: Some("data".into()),
                    value: data,
                },
            ],
        }));
    }

    Ok(decode_type(types_by_id, key_type_id, bytes, None))
}

fn decode_map_value(
    map: &Map,
    types_by_id: &BTreeMap<u32, &BtfType>,
    value_type_id: u32,
    bytes: &[u8],
) -> Result<DecodedValue> {
    if is_prog_array_map(map) {
        return Ok(DecodedValue::Scalar(DecodedScalar {
            ty: "program_id".into(),
            value: decode_unsigned(bytes).to_string(),
        }));
    }
    if is_map_in_map(map) {
        return Ok(DecodedValue::Scalar(DecodedScalar {
            ty: "map_id".into(),
            value: decode_unsigned(bytes).to_string(),
        }));
    }

    Ok(decode_type(types_by_id, value_type_id, bytes, None))
}

fn decode_type(
    types_by_id: &BTreeMap<u32, &BtfType>,
    type_id: u32,
    bytes: &[u8],
    preferred_name: Option<&str>,
) -> DecodedValue {
    let Some(item) = types_by_id.get(&type_id) else {
        return fallback_bytes(preferred_name.map(str::to_owned), bytes);
    };

    match &item.data {
        BtfTypeData::Int(int_type) => DecodedValue::Scalar(DecodedScalar {
            ty: preferred_name
                .map(str::to_owned)
                .unwrap_or_else(|| type_label(item)),
            value: decode_int(bytes, int_type.encoding & 0x1 == 1),
        }),
        BtfTypeData::Enum(enum_type) => decode_enum(item, enum_type, bytes, preferred_name),
        BtfTypeData::Enum64(enum_type) => decode_enum64(item, enum_type, bytes, preferred_name),
        BtfTypeData::Ptr(inner) => DecodedValue::Pointer(DecodedPointer {
            ty: preferred_name
                .map(str::to_owned)
                .unwrap_or_else(|| pointer_type_label(types_by_id, inner.type_id)),
            value: format!("0x{:x}", decode_unsigned(bytes)),
        }),
        BtfTypeData::Array(array) => decode_array(types_by_id, item, array, bytes, preferred_name),
        BtfTypeData::Struct(composite) => {
            decode_composite(types_by_id, item, composite, bytes, preferred_name, true)
        }
        BtfTypeData::Union(composite) => {
            decode_composite(types_by_id, item, composite, bytes, preferred_name, false)
        }
        BtfTypeData::Var(var) => decode_var(types_by_id, item, var.type_id, bytes, preferred_name),
        BtfTypeData::Datasec(datasec) => decode_datasec(types_by_id, item, datasec, bytes),
        BtfTypeData::Typedef(inner) => decode_type(
            types_by_id,
            inner.type_id,
            bytes,
            item.name.as_deref().or(preferred_name),
        ),
        BtfTypeData::Volatile(inner)
        | BtfTypeData::Const(inner)
        | BtfTypeData::Restrict(inner)
        | BtfTypeData::TypeTag(inner) => {
            decode_type(types_by_id, inner.type_id, bytes, preferred_name)
        }
        BtfTypeData::Fwd(_) => fallback_bytes(
            Some(
                preferred_name
                    .map(str::to_owned)
                    .unwrap_or_else(|| type_label(item)),
            ),
            bytes,
        ),
        BtfTypeData::Float(_)
        | BtfTypeData::Func(_)
        | BtfTypeData::FuncProto(_)
        | BtfTypeData::DeclTag(_) => fallback_bytes(
            Some(
                preferred_name
                    .map(str::to_owned)
                    .unwrap_or_else(|| type_label(item)),
            ),
            bytes,
        ),
    }
}

fn decode_var(
    types_by_id: &BTreeMap<u32, &BtfType>,
    item: &BtfType,
    type_id: u32,
    bytes: &[u8],
    preferred_name: Option<&str>,
) -> DecodedValue {
    decode_type(
        types_by_id,
        type_id,
        bytes,
        item.name.as_deref().or(preferred_name),
    )
}

fn decode_datasec(
    types_by_id: &BTreeMap<u32, &BtfType>,
    item: &BtfType,
    datasec: &crate::BtfDatasec,
    bytes: &[u8],
) -> DecodedValue {
    let name = item.name.clone().unwrap_or_else(|| ".data".into());
    let mut fields = Vec::new();

    for variable in &datasec.vars {
        let Some(var_item) = types_by_id.get(&variable.type_id) else {
            fields.push(DecodedField {
                name: Some(format!("#{}", variable.type_id)),
                value: fallback_bytes(None, bytes),
            });
            continue;
        };

        let start = variable.offset as usize;
        let end = start.saturating_add(variable.size as usize);
        let name = var_item
            .name
            .clone()
            .or_else(|| Some(format!("#{}", variable.type_id)));

        let value = match bytes.get(start..end) {
            Some(slice) => decode_type(
                types_by_id,
                variable.type_id,
                slice,
                var_item.name.as_deref(),
            ),
            None => fallback_bytes(
                Some(type_label(var_item)),
                bytes.get(start..).unwrap_or_default(),
            ),
        };

        fields.push(DecodedField { name, value });
    }

    DecodedValue::Datasec(DecodedDatasec { name, fields })
}

fn decode_enum(
    item: &BtfType,
    enum_type: &BtfEnum,
    bytes: &[u8],
    preferred_name: Option<&str>,
) -> DecodedValue {
    let value = decode_signed(bytes);
    let variant = enum_type
        .members
        .iter()
        .find(|member| i64::from(member.value) == value)
        .map(|member| member.name.clone());
    DecodedValue::Enum(DecodedEnum {
        ty: preferred_name
            .map(str::to_owned)
            .unwrap_or_else(|| type_label(item)),
        raw_value: value.to_string(),
        variant,
    })
}

fn decode_enum64(
    item: &BtfType,
    enum_type: &BtfEnum64,
    bytes: &[u8],
    preferred_name: Option<&str>,
) -> DecodedValue {
    let value = decode_unsigned(bytes);
    let variant = enum_type
        .members
        .iter()
        .find(|member| member.value == value)
        .map(|member| member.name.clone());
    DecodedValue::Enum(DecodedEnum {
        ty: preferred_name
            .map(str::to_owned)
            .unwrap_or_else(|| type_label(item)),
        raw_value: value.to_string(),
        variant,
    })
}

fn decode_array(
    types_by_id: &BTreeMap<u32, &BtfType>,
    item: &BtfType,
    array: &crate::BtfArray,
    bytes: &[u8],
    preferred_name: Option<&str>,
) -> DecodedValue {
    let Some(element_size) = type_size(types_by_id, array.type_id) else {
        return fallback_bytes(
            Some(
                preferred_name
                    .map(str::to_owned)
                    .unwrap_or_else(|| type_label(item)),
            ),
            bytes,
        );
    };
    if element_size == 0 {
        return fallback_bytes(
            Some(
                preferred_name
                    .map(str::to_owned)
                    .unwrap_or_else(|| type_label(item)),
            ),
            bytes,
        );
    }

    let mut elements = Vec::new();
    let mut offset = 0usize;
    for _ in 0..array.nr_elems {
        let Some(chunk) = bytes.get(offset..offset + element_size) else {
            return fallback_bytes(
                Some(
                    preferred_name
                        .map(str::to_owned)
                        .unwrap_or_else(|| type_label(item)),
                ),
                bytes,
            );
        };
        elements.push(decode_type(types_by_id, array.type_id, chunk, None));
        offset += element_size;
    }

    DecodedValue::Array(DecodedArray {
        ty: preferred_name
            .map(str::to_owned)
            .unwrap_or_else(|| array_type_label(types_by_id, array)),
        elements,
    })
}

fn decode_composite(
    types_by_id: &BTreeMap<u32, &BtfType>,
    item: &BtfType,
    composite: &BtfComposite,
    bytes: &[u8],
    preferred_name: Option<&str>,
    is_struct: bool,
) -> DecodedValue {
    let mut fields = Vec::new();
    for field in &composite.members {
        let start = (field.bits_offset / 8) as usize;
        let Some(field_size) = type_size(types_by_id, field.type_id) else {
            fields.push(DecodedField {
                name: field.name.clone(),
                value: fallback_bytes(
                    type_name_by_id(types_by_id, field.type_id),
                    bytes.get(start..).unwrap_or(bytes),
                ),
            });
            continue;
        };

        let end = if is_struct {
            start.saturating_add(field_size)
        } else {
            field_size
        };
        let Some(slice) = bytes.get(start..end) else {
            fields.push(DecodedField {
                name: field.name.clone(),
                value: fallback_bytes(type_name_by_id(types_by_id, field.type_id), bytes),
            });
            continue;
        };

        fields.push(DecodedField {
            name: field.name.clone(),
            value: decode_type(types_by_id, field.type_id, slice, None),
        });
    }

    let ty = preferred_name
        .map(str::to_owned)
        .unwrap_or_else(|| type_label(item));
    let composite = DecodedComposite { ty, fields };
    if is_struct {
        DecodedValue::Struct(composite)
    } else {
        DecodedValue::Union(composite)
    }
}

fn type_size(types_by_id: &BTreeMap<u32, &BtfType>, type_id: u32) -> Option<usize> {
    let item = types_by_id.get(&type_id)?;
    match &item.data {
        BtfTypeData::Int(int_type) => Some(int_type.size as usize),
        BtfTypeData::Enum(enum_type) => Some(enum_type.size as usize),
        BtfTypeData::Enum64(enum_type) => Some(enum_type.size as usize),
        BtfTypeData::Float(float_type) => Some(float_type.size as usize),
        BtfTypeData::Ptr(_) => Some(POINTER_SIZE),
        BtfTypeData::Array(array) => {
            Some(type_size(types_by_id, array.type_id)? * array.nr_elems as usize)
        }
        BtfTypeData::Struct(composite) | BtfTypeData::Union(composite) => {
            Some(composite.size as usize)
        }
        BtfTypeData::Typedef(inner)
        | BtfTypeData::Volatile(inner)
        | BtfTypeData::Const(inner)
        | BtfTypeData::Restrict(inner)
        | BtfTypeData::TypeTag(inner) => type_size(types_by_id, inner.type_id),
        BtfTypeData::Fwd(_)
        | BtfTypeData::Func(_)
        | BtfTypeData::FuncProto(_)
        | BtfTypeData::Var(_)
        | BtfTypeData::Datasec(_)
        | BtfTypeData::DeclTag(_) => None,
    }
}

fn fallback_bytes(ty: Option<String>, bytes: &[u8]) -> DecodedValue {
    DecodedValue::Bytes(DecodedBytes {
        ty,
        bytes: bytes.to_vec(),
    })
}

fn type_name_by_id(types_by_id: &BTreeMap<u32, &BtfType>, type_id: u32) -> Option<String> {
    types_by_id.get(&type_id).map(|item| type_label(item))
}

fn type_label(item: &BtfType) -> String {
    match item.kind {
        BtfKind::Struct => item
            .name
            .as_deref()
            .map(|name| format!("struct {name}"))
            .unwrap_or_else(|| "struct".into()),
        BtfKind::Union => item
            .name
            .as_deref()
            .map(|name| format!("union {name}"))
            .unwrap_or_else(|| "union".into()),
        BtfKind::Fwd => match &item.data {
            BtfTypeData::Fwd(fwd) => item
                .name
                .as_deref()
                .map(|name| {
                    if fwd.fwd_kind == 1 {
                        format!("union {name}")
                    } else {
                        format!("struct {name}")
                    }
                })
                .unwrap_or_else(|| "struct".into()),
            _ => "struct".into(),
        },
        BtfKind::Enum | BtfKind::Enum64 => item
            .name
            .as_deref()
            .map(|name| format!("enum {name}"))
            .unwrap_or_else(|| "enum".into()),
        _ => item
            .name
            .clone()
            .unwrap_or_else(|| item.kind.to_string().to_ascii_lowercase()),
    }
}

fn array_type_label(types_by_id: &BTreeMap<u32, &BtfType>, array: &crate::BtfArray) -> String {
    let element = type_name_by_id(types_by_id, array.type_id).unwrap_or_else(|| "void".into());
    format!("{element}[{}]", array.nr_elems)
}

fn pointer_type_label(types_by_id: &BTreeMap<u32, &BtfType>, type_id: u32) -> String {
    let base = type_name_by_id(types_by_id, type_id).unwrap_or_else(|| "void".into());
    format!("{base} *")
}

fn decode_unsigned(bytes: &[u8]) -> u64 {
    let mut padded = [0u8; 8];
    let count = bytes.len().min(8);
    padded[..count].copy_from_slice(&bytes[..count]);
    u64::from_le_bytes(padded)
}

fn decode_signed(bytes: &[u8]) -> i64 {
    let mut padded = [0u8; 8];
    let count = bytes.len().min(8);
    padded[..count].copy_from_slice(&bytes[..count]);
    if count > 0 && (bytes[count - 1] & 0x80) != 0 {
        for byte in &mut padded[count..] {
            *byte = 0xff;
        }
    }
    i64::from_le_bytes(padded)
}

fn decode_int(bytes: &[u8], signed: bool) -> String {
    if signed {
        decode_signed(bytes).to_string()
    } else {
        decode_unsigned(bytes).to_string()
    }
}

fn is_lpm_trie_map(map: &Map) -> bool {
    matches!(map.kind.0.as_str(), "lpmtrie" | "lpm_trie")
}

fn is_prog_array_map(map: &Map) -> bool {
    matches!(map.kind.0.as_str(), "progarray" | "prog_array")
}

fn is_map_in_map(map: &Map) -> bool {
    matches!(
        map.kind.0.as_str(),
        "arrayofmaps" | "hashofmaps" | "array_of_maps" | "hash_of_maps"
    )
}

#[cfg(test)]
mod tests {
    use crate::{
        summarize_types, BpfType, BtfArray, BtfComposite, BtfDatasec, BtfDatasecVar, BtfEnum,
        BtfEnum64, BtfEnum64Member, BtfEnumMember, BtfFwd, BtfId, BtfInt, BtfKind, BtfMember,
        BtfOwnerKind, BtfType, BtfTypeData, BtfTypeIdRef, BtfVar, MapEntry, MapEntryValue,
    };

    use super::{
        decode_map_entries, DecodedArray, DecodedBytes, DecodedComposite, DecodedDatasec,
        DecodedEnum, DecodedField, DecodedMapEntry, DecodedPointer, DecodedScalar, DecodedValue,
    };

    #[test]
    fn decodes_scalar_integer_key_and_value() {
        let btf = btf_with_types(vec![int_type(1, "__u32", 4, false)]);
        let map = map_with_btf("hash", Some(1), Some(1));
        let raw_entries = raw_entries(
            "hash",
            vec![MapEntry {
                key: vec![1, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![42, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries,
            vec![DecodedMapEntry {
                key: DecodedValue::Scalar(DecodedScalar {
                    ty: "__u32".into(),
                    value: "1".into(),
                }),
                value: DecodedValue::Scalar(DecodedScalar {
                    ty: "__u32".into(),
                    value: "42".into(),
                }),
            }]
        );
    }

    #[test]
    fn decodes_typedef_and_enum_values() {
        let btf = btf_with_types(vec![
            int_type(1, "int", 4, true),
            BtfType {
                id: 2,
                kind: BtfKind::Enum,
                name: Some("color".into()),
                data: BtfTypeData::Enum(BtfEnum {
                    size: 4,
                    members: vec![
                        BtfEnumMember {
                            name: "RED".into(),
                            value: 1,
                        },
                        BtfEnumMember {
                            name: "BLUE".into(),
                            value: 2,
                        },
                    ],
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Typedef,
                name: Some("color_t".into()),
                data: BtfTypeData::Typedef(BtfTypeIdRef { type_id: 2 }),
            },
        ]);
        let map = map_with_btf("hash", Some(1), Some(3));
        let raw_entries = raw_entries(
            "hash",
            vec![MapEntry {
                key: vec![7, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![2, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Enum(DecodedEnum {
                ty: "color_t".into(),
                raw_value: "2".into(),
                variant: Some("BLUE".into()),
            })
        );
    }

    #[test]
    fn decodes_struct_with_nested_array_fields() {
        let btf = btf_with_types(vec![
            int_type(1, "__u32", 4, false),
            BtfType {
                id: 2,
                kind: BtfKind::Array,
                name: None,
                data: BtfTypeData::Array(BtfArray {
                    type_id: 1,
                    index_type_id: 1,
                    nr_elems: 4,
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Struct,
                name: Some("flow4".into()),
                data: BtfTypeData::Struct(BtfComposite {
                    size: 24,
                    members: vec![
                        BtfMember {
                            name: Some("src".into()),
                            type_id: 1,
                            bits_offset: 0,
                        },
                        BtfMember {
                            name: Some("dst".into()),
                            type_id: 2,
                            bits_offset: 32,
                        },
                        BtfMember {
                            name: Some("sport".into()),
                            type_id: 1,
                            bits_offset: 160,
                        },
                    ],
                }),
            },
        ]);
        let map = map_with_btf("hash", Some(3), Some(3));
        let raw_entries = raw_entries(
            "hash",
            vec![MapEntry {
                key: vec![
                    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 9, 0, 0, 0,
                ],
                value: MapEntryValue::Bytes(vec![
                    1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 9, 0, 0, 0,
                ]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Struct(DecodedComposite {
                ty: "struct flow4".into(),
                fields: vec![
                    DecodedField {
                        name: Some("src".into()),
                        value: DecodedValue::Scalar(DecodedScalar {
                            ty: "__u32".into(),
                            value: "1".into(),
                        }),
                    },
                    DecodedField {
                        name: Some("dst".into()),
                        value: DecodedValue::Array(DecodedArray {
                            ty: "__u32[4]".into(),
                            elements: vec![
                                DecodedValue::Scalar(DecodedScalar {
                                    ty: "__u32".into(),
                                    value: "2".into(),
                                }),
                                DecodedValue::Scalar(DecodedScalar {
                                    ty: "__u32".into(),
                                    value: "3".into(),
                                }),
                                DecodedValue::Scalar(DecodedScalar {
                                    ty: "__u32".into(),
                                    value: "4".into(),
                                }),
                                DecodedValue::Scalar(DecodedScalar {
                                    ty: "__u32".into(),
                                    value: "5".into(),
                                }),
                            ],
                        }),
                    },
                    DecodedField {
                        name: Some("sport".into()),
                        value: DecodedValue::Scalar(DecodedScalar {
                            ty: "__u32".into(),
                            value: "9".into(),
                        }),
                    },
                ],
            })
        );
    }

    #[test]
    fn decodes_anonymous_union_inside_struct() {
        let btf = btf_with_types(vec![
            int_type(1, "__u32", 4, false),
            int_type(2, "__u64", 8, false),
            BtfType {
                id: 3,
                kind: BtfKind::Fwd,
                name: Some("bpf_sock".into()),
                data: BtfTypeData::Fwd(BtfFwd { fwd_kind: 0 }),
            },
            BtfType {
                id: 4,
                kind: BtfKind::Ptr,
                name: None,
                data: BtfTypeData::Ptr(BtfTypeIdRef { type_id: 3 }),
            },
            BtfType {
                id: 5,
                kind: BtfKind::Union,
                name: None,
                data: BtfTypeData::Union(BtfComposite {
                    size: 8,
                    members: vec![
                        BtfMember {
                            name: Some("sk".into()),
                            type_id: 4,
                            bits_offset: 0,
                        },
                        BtfMember {
                            name: Some("cookie".into()),
                            type_id: 2,
                            bits_offset: 0,
                        },
                    ],
                }),
            },
            BtfType {
                id: 6,
                kind: BtfKind::Struct,
                name: Some("lookup".into()),
                data: BtfTypeData::Struct(BtfComposite {
                    size: 12,
                    members: vec![
                        BtfMember {
                            name: None,
                            type_id: 5,
                            bits_offset: 0,
                        },
                        BtfMember {
                            name: Some("family".into()),
                            type_id: 1,
                            bits_offset: 64,
                        },
                    ],
                }),
            },
        ]);
        let map = map_with_btf("hash", Some(1), Some(6));
        let raw_entries = raw_entries(
            "hash",
            vec![MapEntry {
                key: vec![1, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![0x34, 0x12, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Struct(DecodedComposite {
                ty: "struct lookup".into(),
                fields: vec![
                    DecodedField {
                        name: None,
                        value: DecodedValue::Union(DecodedComposite {
                            ty: "union".into(),
                            fields: vec![
                                DecodedField {
                                    name: Some("sk".into()),
                                    value: DecodedValue::Pointer(DecodedPointer {
                                        ty: "struct bpf_sock *".into(),
                                        value: "0x1234".into(),
                                    }),
                                },
                                DecodedField {
                                    name: Some("cookie".into()),
                                    value: DecodedValue::Scalar(DecodedScalar {
                                        ty: "__u64".into(),
                                        value: "4660".into(),
                                    }),
                                },
                            ],
                        }),
                    },
                    DecodedField {
                        name: Some("family".into()),
                        value: DecodedValue::Scalar(DecodedScalar {
                            ty: "__u32".into(),
                            value: "2".into(),
                        }),
                    },
                ],
            })
        );
    }

    #[test]
    fn decodes_percpu_values_per_cpu() {
        let btf = btf_with_types(vec![int_type(1, "__u32", 4, false)]);
        let map = map_with_btf("percpuhash", Some(1), Some(1));
        let raw_entries = raw_entries(
            "percpuhash",
            vec![MapEntry {
                key: vec![1, 0, 0, 0],
                value: MapEntryValue::PerCpu(vec![vec![10, 0, 0, 0], vec![20, 0, 0, 0]]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::PerCpu(vec![
                DecodedValue::Scalar(DecodedScalar {
                    ty: "__u32".into(),
                    value: "10".into(),
                }),
                DecodedValue::Scalar(DecodedScalar {
                    ty: "__u32".into(),
                    value: "20".into(),
                }),
            ])
        );
    }

    #[test]
    fn unsupported_subtree_falls_back_to_raw_bytes() {
        let btf = btf_with_types(vec![
            int_type(1, "__u32", 4, false),
            BtfType {
                id: 2,
                kind: BtfKind::Fwd,
                name: Some("mystery".into()),
                data: BtfTypeData::Fwd(BtfFwd { fwd_kind: 0 }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Struct,
                name: Some("wrapper".into()),
                data: BtfTypeData::Struct(BtfComposite {
                    size: 8,
                    members: vec![
                        BtfMember {
                            name: Some("known".into()),
                            type_id: 1,
                            bits_offset: 0,
                        },
                        BtfMember {
                            name: Some("unknown".into()),
                            type_id: 2,
                            bits_offset: 32,
                        },
                    ],
                }),
            },
        ]);
        let map = map_with_btf("hash", Some(1), Some(3));
        let raw_entries = raw_entries(
            "hash",
            vec![MapEntry {
                key: vec![1, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![7, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Struct(DecodedComposite {
                ty: "struct wrapper".into(),
                fields: vec![
                    DecodedField {
                        name: Some("known".into()),
                        value: DecodedValue::Scalar(DecodedScalar {
                            ty: "__u32".into(),
                            value: "7".into(),
                        }),
                    },
                    DecodedField {
                        name: Some("unknown".into()),
                        value: DecodedValue::Bytes(DecodedBytes {
                            ty: Some("struct mystery".into()),
                            bytes: vec![0xaa, 0xbb, 0xcc, 0xdd],
                        }),
                    },
                ],
            })
        );
    }

    #[test]
    fn decodes_lpm_trie_keys_with_prefix_header() {
        let btf = btf_with_types(vec![int_type(1, "__u32", 4, false)]);
        let map = map_with_btf("lpmtrie", Some(1), Some(1));
        let raw_entries = raw_entries(
            "lpmtrie",
            vec![MapEntry {
                key: vec![24, 0, 0, 0, 192, 168, 1, 0],
                value: MapEntryValue::Bytes(vec![1, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].key,
            DecodedValue::Struct(DecodedComposite {
                ty: "struct bpf_lpm_trie_key".into(),
                fields: vec![
                    DecodedField {
                        name: Some("prefixlen".into()),
                        value: DecodedValue::Scalar(DecodedScalar {
                            ty: "__u32".into(),
                            value: "24".into(),
                        }),
                    },
                    DecodedField {
                        name: Some("data".into()),
                        value: DecodedValue::Scalar(DecodedScalar {
                            ty: "__u32".into(),
                            value: "108736".into(),
                        }),
                    },
                ],
            })
        );
    }

    #[test]
    fn renders_prog_array_values_as_program_ids() {
        let btf = btf_with_types(vec![int_type(1, "__u32", 4, false)]);
        let map = map_with_btf("progarray", Some(1), Some(1));
        let raw_entries = raw_entries(
            "progarray",
            vec![MapEntry {
                key: vec![0, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![17, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Scalar(DecodedScalar {
                ty: "program_id".into(),
                value: "17".into(),
            })
        );
    }

    #[test]
    fn renders_map_in_map_values_as_map_ids() {
        let btf = btf_with_types(vec![int_type(1, "__u32", 4, false)]);
        let map = map_with_btf("arrayofmaps", Some(1), Some(1));
        let raw_entries = raw_entries(
            "arrayofmaps",
            vec![MapEntry {
                key: vec![0, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![9, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Scalar(DecodedScalar {
                ty: "map_id".into(),
                value: "9".into(),
            })
        );
    }

    #[test]
    fn decodes_enum64_values() {
        let btf = btf_with_types(vec![
            int_type(1, "__u32", 4, false),
            BtfType {
                id: 2,
                kind: BtfKind::Enum64,
                name: Some("big".into()),
                data: BtfTypeData::Enum64(BtfEnum64 {
                    size: 8,
                    members: vec![BtfEnum64Member {
                        name: "TOKEN".into(),
                        value: 0x10_0000_0001,
                    }],
                }),
            },
        ]);
        let map = map_with_btf("hash", Some(1), Some(2));
        let raw_entries = raw_entries(
            "hash",
            vec![MapEntry {
                key: vec![1, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![1, 0, 0, 0, 16, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Enum(DecodedEnum {
                ty: "enum big".into(),
                raw_value: "68719476737".into(),
                variant: Some("TOKEN".into()),
            })
        );
    }

    #[test]
    fn decodes_rodata_datasec_with_named_variables() {
        let btf = btf_with_types(vec![
            int_type(1, "__u32", 4, false),
            BtfType {
                id: 2,
                kind: BtfKind::Array,
                name: None,
                data: BtfTypeData::Array(BtfArray {
                    type_id: 1,
                    index_type_id: 1,
                    nr_elems: 2,
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Var,
                name: Some("config_enabled".into()),
                data: BtfTypeData::Var(BtfVar {
                    type_id: 1,
                    linkage: 0,
                }),
            },
            BtfType {
                id: 4,
                kind: BtfKind::Var,
                name: Some("config_ports".into()),
                data: BtfTypeData::Var(BtfVar {
                    type_id: 2,
                    linkage: 0,
                }),
            },
            BtfType {
                id: 5,
                kind: BtfKind::Datasec,
                name: Some(".rodata".into()),
                data: BtfTypeData::Datasec(BtfDatasec {
                    size: 12,
                    vars: vec![
                        BtfDatasecVar {
                            type_id: 3,
                            offset: 0,
                            size: 4,
                        },
                        BtfDatasecVar {
                            type_id: 4,
                            offset: 4,
                            size: 8,
                        },
                    ],
                }),
            },
        ]);
        let map = map_with_btf("array", Some(1), Some(5));
        let raw_entries = raw_entries(
            "array",
            vec![MapEntry {
                key: vec![0, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![1, 0, 0, 0, 187, 1, 0, 0, 22, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Datasec(DecodedDatasec {
                name: ".rodata".into(),
                fields: vec![
                    DecodedField {
                        name: Some("config_enabled".into()),
                        value: DecodedValue::Scalar(DecodedScalar {
                            ty: "config_enabled".into(),
                            value: "1".into(),
                        }),
                    },
                    DecodedField {
                        name: Some("config_ports".into()),
                        value: DecodedValue::Array(DecodedArray {
                            ty: "config_ports".into(),
                            elements: vec![
                                DecodedValue::Scalar(DecodedScalar {
                                    ty: "__u32".into(),
                                    value: "443".into(),
                                }),
                                DecodedValue::Scalar(DecodedScalar {
                                    ty: "__u32".into(),
                                    value: "22".into(),
                                }),
                            ],
                        }),
                    },
                ],
            })
        );
    }

    #[test]
    fn datasec_variable_out_of_bounds_falls_back_per_variable() {
        let btf = btf_with_types(vec![
            int_type(1, "__u32", 4, false),
            BtfType {
                id: 2,
                kind: BtfKind::Var,
                name: Some("config_ok".into()),
                data: BtfTypeData::Var(BtfVar {
                    type_id: 1,
                    linkage: 0,
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Var,
                name: Some("config_bad".into()),
                data: BtfTypeData::Var(BtfVar {
                    type_id: 1,
                    linkage: 0,
                }),
            },
            BtfType {
                id: 4,
                kind: BtfKind::Datasec,
                name: Some(".rodata".into()),
                data: BtfTypeData::Datasec(BtfDatasec {
                    size: 12,
                    vars: vec![
                        BtfDatasecVar {
                            type_id: 2,
                            offset: 0,
                            size: 4,
                        },
                        BtfDatasecVar {
                            type_id: 3,
                            offset: 8,
                            size: 4,
                        },
                    ],
                }),
            },
        ]);
        let map = map_with_btf("array", Some(1), Some(4));
        let raw_entries = raw_entries(
            "array",
            vec![MapEntry {
                key: vec![0, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![7, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Datasec(DecodedDatasec {
                name: ".rodata".into(),
                fields: vec![
                    DecodedField {
                        name: Some("config_ok".into()),
                        value: DecodedValue::Scalar(DecodedScalar {
                            ty: "config_ok".into(),
                            value: "7".into(),
                        }),
                    },
                    DecodedField {
                        name: Some("config_bad".into()),
                        value: DecodedValue::Bytes(DecodedBytes {
                            ty: Some("config_bad".into()),
                            bytes: vec![],
                        }),
                    },
                ],
            })
        );
    }

    #[test]
    fn infers_single_attached_datasec_when_value_type_id_is_missing() {
        let btf = btf_with_types(vec![
            int_type(1, "__u32", 4, false),
            BtfType {
                id: 2,
                kind: BtfKind::Var,
                name: Some("config_enabled".into()),
                data: BtfTypeData::Var(BtfVar {
                    type_id: 1,
                    linkage: 0,
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Datasec,
                name: Some(".rodata".into()),
                data: BtfTypeData::Datasec(BtfDatasec {
                    size: 4,
                    vars: vec![BtfDatasecVar {
                        type_id: 2,
                        offset: 0,
                        size: 4,
                    }],
                }),
            },
        ]);
        let map = map_with_btf("array", Some(1), None);
        let raw_entries = raw_entries(
            "array",
            vec![MapEntry {
                key: vec![0, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![1, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Datasec(DecodedDatasec {
                name: ".rodata".into(),
                fields: vec![DecodedField {
                    name: Some("config_enabled".into()),
                    value: DecodedValue::Scalar(DecodedScalar {
                        ty: "config_enabled".into(),
                        value: "1".into(),
                    }),
                }],
            })
        );
    }

    #[test]
    fn decodes_value_when_key_type_id_is_missing() {
        let btf = btf_with_types(vec![
            int_type(1, "__u32", 4, false),
            BtfType {
                id: 2,
                kind: BtfKind::Var,
                name: Some("config_enabled".into()),
                data: BtfTypeData::Var(BtfVar {
                    type_id: 1,
                    linkage: 0,
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Datasec,
                name: Some(".rodata".into()),
                data: BtfTypeData::Datasec(BtfDatasec {
                    size: 4,
                    vars: vec![BtfDatasecVar {
                        type_id: 2,
                        offset: 0,
                        size: 4,
                    }],
                }),
            },
        ]);
        let map = map_with_btf("array", None, None);
        let raw_entries = raw_entries(
            "array",
            vec![MapEntry {
                key: vec![0, 0, 0, 0],
                value: MapEntryValue::Bytes(vec![1, 0, 0, 0]),
            }],
        );

        let decoded = decode_map_entries(&map, &btf, raw_entries).unwrap();

        assert_eq!(
            decoded.entries[0].key,
            DecodedValue::Bytes(DecodedBytes {
                ty: None,
                bytes: vec![0, 0, 0, 0],
            })
        );
        assert_eq!(
            decoded.entries[0].value,
            DecodedValue::Datasec(DecodedDatasec {
                name: ".rodata".into(),
                fields: vec![DecodedField {
                    name: Some("config_enabled".into()),
                    value: DecodedValue::Scalar(DecodedScalar {
                        ty: "config_enabled".into(),
                        value: "1".into(),
                    }),
                }],
            })
        );
    }

    fn int_type(id: u32, name: &str, size: u32, signed: bool) -> BtfType {
        BtfType {
            id,
            kind: BtfKind::Int,
            name: Some(name.into()),
            data: BtfTypeData::Int(BtfInt {
                size,
                bits_offset: 0,
                nr_bits: (size * 8) as u8,
                encoding: if signed { 1 } else { 0 },
            }),
        }
    }

    fn map_with_btf(
        kind: &str,
        key_type_id: Option<u32>,
        value_type_id: Option<u32>,
    ) -> crate::Map {
        crate::Map {
            id: crate::MapId(1),
            name: "demo".into(),
            kind: BpfType(kind.into()),
            key_size: 4,
            value_size: 4,
            max_entries: 16,
            flags: 0,
            btf_id: Some(BtfId(1)),
            btf_key_type_id: key_type_id,
            btf_value_type_id: value_type_id,
            pin_path: None,
            program_ids: Vec::new(),
        }
    }

    fn raw_entries(kind: &str, entries: Vec<MapEntry>) -> crate::MapEntries {
        crate::MapEntries {
            map_id: crate::MapId(1),
            map_type: BpfType(kind.into()),
            key_size: 4,
            value_size: 4,
            entries,
            truncated: false,
        }
    }

    fn btf_with_types(types: Vec<BtfType>) -> crate::Btf {
        let summary = summarize_types(&types).unwrap();
        crate::Btf {
            id: BtfId(1),
            name: Some("demo".into()),
            size: Some(0),
            is_kernel: false,
            owner_kind: BtfOwnerKind::Map,
            owner_label: Some("demo".into()),
            summary: Some(summary),
            parsed_types: Some(types),
            program_ids: Vec::new(),
            map_ids: vec![crate::MapId(1)],
        }
    }
}
