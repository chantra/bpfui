//! Native parsing and summarization for raw BTF blobs.

use std::collections::BTreeMap;

use crate::{Error, Result};

const BTF_MAGIC: u16 = 0xeb9f;
const BTF_MIN_HEADER_LEN: usize = 24;

/// Parsed summary information for a BTF object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfSummary {
    /// Total number of parsed BTF types.
    pub type_count: usize,
    /// Count of parsed types grouped by BTF kind.
    pub kind_counts: BTreeMap<BtfKind, usize>,
    /// Named types extracted from the blob.
    pub named_types: Vec<BtfTypeSummary>,
    /// All parsed top-level BTF items in type-id order.
    pub top_level_items: Vec<BtfTypeSummary>,
}

/// A compact summary for a single BTF type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfTypeSummary {
    /// Numeric type id.
    pub id: u32,
    /// Parsed BTF kind.
    pub kind: BtfKind,
    /// Type name if present.
    pub name: Option<String>,
    /// One-line compact display string.
    pub display: String,
}

/// BTF kinds summarized by the parser.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum BtfKind {
    /// Integer type.
    Int,
    /// Pointer type.
    Ptr,
    /// Array type.
    Array,
    /// Struct type.
    Struct,
    /// Union type.
    Union,
    /// Enumeration up to 32 bits.
    Enum,
    /// Forward declaration.
    Fwd,
    /// Typedef.
    Typedef,
    /// Volatile qualifier.
    Volatile,
    /// Const qualifier.
    Const,
    /// Restrict qualifier.
    Restrict,
    /// Function definition.
    Func,
    /// Function prototype.
    FuncProto,
    /// Variable.
    Var,
    /// Data section.
    Datasec,
    /// Floating-point type.
    Float,
    /// Declaration tag.
    DeclTag,
    /// Type tag.
    TypeTag,
    /// 64-bit enumeration.
    Enum64,
}

impl BtfKind {
    fn from_u32(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Int),
            2 => Some(Self::Ptr),
            3 => Some(Self::Array),
            4 => Some(Self::Struct),
            5 => Some(Self::Union),
            6 => Some(Self::Enum),
            7 => Some(Self::Fwd),
            8 => Some(Self::Typedef),
            9 => Some(Self::Volatile),
            10 => Some(Self::Const),
            11 => Some(Self::Restrict),
            12 => Some(Self::Func),
            13 => Some(Self::FuncProto),
            14 => Some(Self::Var),
            15 => Some(Self::Datasec),
            16 => Some(Self::Float),
            17 => Some(Self::DeclTag),
            18 => Some(Self::TypeTag),
            19 => Some(Self::Enum64),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Int => "INT",
            Self::Ptr => "PTR",
            Self::Array => "ARRAY",
            Self::Struct => "STRUCT",
            Self::Union => "UNION",
            Self::Enum => "ENUM",
            Self::Fwd => "FWD",
            Self::Typedef => "TYPEDEF",
            Self::Volatile => "VOLATILE",
            Self::Const => "CONST",
            Self::Restrict => "RESTRICT",
            Self::Func => "FUNC",
            Self::FuncProto => "FUNC_PROTO",
            Self::Var => "VAR",
            Self::Datasec => "DATASEC",
            Self::Float => "FLOAT",
            Self::DeclTag => "DECL_TAG",
            Self::TypeTag => "TYPE_TAG",
            Self::Enum64 => "ENUM64",
        }
    }
}

impl std::fmt::Display for BtfKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parses a raw BTF blob into a compact summary for browsing.
pub fn parse_btf_summary(raw: &[u8]) -> Result<BtfSummary> {
    if raw.len() < BTF_MIN_HEADER_LEN {
        return Err(Error::Query(
            "failed to parse BTF summary: blob too small".into(),
        ));
    }

    let magic = read_u16(raw, 0)?;
    if magic != BTF_MAGIC {
        return Err(Error::Query(format!(
            "failed to parse BTF summary: unexpected magic 0x{magic:04x}"
        )));
    }

    let hdr_len = read_u32(raw, 4)? as usize;
    let type_off = read_u32(raw, 8)? as usize;
    let type_len = read_u32(raw, 12)? as usize;
    let str_off = read_u32(raw, 16)? as usize;
    let str_len = read_u32(raw, 20)? as usize;

    let type_start = hdr_len
        .checked_add(type_off)
        .ok_or_else(|| Error::Query("failed to parse BTF summary: invalid type offset".into()))?;
    let type_end = type_start
        .checked_add(type_len)
        .ok_or_else(|| Error::Query("failed to parse BTF summary: invalid type length".into()))?;
    let str_start = hdr_len.checked_add(str_off).ok_or_else(|| {
        Error::Query("failed to parse BTF summary: invalid string section offset".into())
    })?;
    let str_end = str_start.checked_add(str_len).ok_or_else(|| {
        Error::Query("failed to parse BTF summary: invalid string section length".into())
    })?;

    if type_end > raw.len() || str_end > raw.len() {
        return Err(Error::Query(
            "failed to parse BTF summary: section extends past blob".into(),
        ));
    }

    let mut kind_counts = BTreeMap::new();
    let mut named_types = Vec::new();
    let mut top_level_items = Vec::new();
    let type_section = &raw[type_start..type_end];
    let strings = &raw[str_start..str_end];
    let mut cursor = 0usize;
    let mut type_id = 1u32;

    while cursor < type_section.len() {
        if type_section.len() - cursor < 12 {
            return Err(Error::Query(
                "failed to parse BTF summary: truncated type record".into(),
            ));
        }

        let name_off = read_u32(type_section, cursor)? as usize;
        let info = read_u32(type_section, cursor + 4)?;
        let size_or_type = read_u32(type_section, cursor + 8)?;
        let vlen = (info & 0xffff) as usize;
        let kind = BtfKind::from_u32((info >> 24) & 0x1f).ok_or_else(|| {
            Error::Query(format!(
                "failed to parse BTF summary: unsupported kind {}",
                (info >> 24) & 0x1f
            ))
        })?;

        let extra_len = type_extra_len(kind, vlen);
        if cursor + 12 + extra_len > type_section.len() {
            return Err(Error::Query(
                "failed to parse BTF summary: truncated kind-specific payload".into(),
            ));
        }

        let name = read_btf_string(strings, name_off)?;
        let summary = BtfTypeSummary {
            id: type_id,
            kind,
            name: name.clone(),
            display: format_type_display(kind, type_id, name.as_deref(), size_or_type, vlen),
        };
        *kind_counts.entry(kind).or_insert(0) += 1;
        if name.is_some() {
            named_types.push(summary.clone());
        }
        top_level_items.push(summary);

        cursor += 12 + extra_len;
        type_id += 1;
    }

    Ok(BtfSummary {
        type_count: top_level_items.len(),
        kind_counts,
        named_types,
        top_level_items,
    })
}

fn type_extra_len(kind: BtfKind, vlen: usize) -> usize {
    match kind {
        BtfKind::Int => 4,
        BtfKind::Array => 12,
        BtfKind::Struct | BtfKind::Union => vlen * 12,
        BtfKind::Enum => vlen * 8,
        BtfKind::FuncProto => vlen * 8,
        BtfKind::Var => 4,
        BtfKind::Datasec => vlen * 12,
        BtfKind::DeclTag => 8,
        BtfKind::Enum64 => vlen * 12,
        BtfKind::Ptr
        | BtfKind::Fwd
        | BtfKind::Typedef
        | BtfKind::Volatile
        | BtfKind::Const
        | BtfKind::Restrict
        | BtfKind::Func
        | BtfKind::Float
        | BtfKind::TypeTag => 0,
    }
}

fn format_type_display(
    kind: BtfKind,
    id: u32,
    name: Option<&str>,
    size_or_type: u32,
    vlen: usize,
) -> String {
    let label = name.unwrap_or("(anon)");
    match kind {
        BtfKind::Int => format!("{} {} {} size={}", kind, id, label, size_or_type),
        BtfKind::Ptr => format!("{} {} {} -> {}", kind, id, label, size_or_type),
        BtfKind::Array => format!("{} {} {}", kind, id, label),
        BtfKind::Struct | BtfKind::Union => {
            format!(
                "{} {} {} size={} members={}",
                kind, id, label, size_or_type, vlen
            )
        }
        BtfKind::Enum | BtfKind::Enum64 => {
            format!("{} {} {} entries={}", kind, id, label, vlen)
        }
        BtfKind::Fwd => format!("{} {} {}", kind, id, label),
        BtfKind::Typedef
        | BtfKind::Volatile
        | BtfKind::Const
        | BtfKind::Restrict
        | BtfKind::TypeTag => format!("{} {} {} -> {}", kind, id, label, size_or_type),
        BtfKind::Func => format!("{} {} {} -> proto {}", kind, id, label, size_or_type),
        BtfKind::FuncProto => format!("{} {} {} params={}", kind, id, label, vlen),
        BtfKind::Var => format!("{} {} {} -> {}", kind, id, label, size_or_type),
        BtfKind::Datasec => {
            format!(
                "{} {} {} size={} vars={}",
                kind, id, label, size_or_type, vlen
            )
        }
        BtfKind::Float => format!("{} {} {} size={}", kind, id, label, size_or_type),
        BtfKind::DeclTag => format!("{} {} {}", kind, id, label),
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| Error::Query("failed to parse BTF summary: truncated u16".into()))?;
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| Error::Query("failed to parse BTF summary: truncated u32".into()))?;
    Ok(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn read_btf_string(strings: &[u8], offset: usize) -> Result<Option<String>> {
    if offset == 0 {
        return Ok(None);
    }

    let rest = strings
        .get(offset..)
        .ok_or_else(|| Error::Query("failed to parse BTF summary: bad string offset".into()))?;
    let end = rest
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| Error::Query("failed to parse BTF summary: unterminated string".into()))?;
    let text = String::from_utf8(rest[..end].to_vec())
        .map_err(|_| Error::Query("failed to parse BTF summary: invalid UTF-8 string".into()))?;
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_btf_summary, BtfKind, BTF_MAGIC};

    #[test]
    fn parses_basic_kinds_from_a_valid_blob() {
        let raw = sample_btf_blob();
        let summary = parse_btf_summary(&raw).unwrap();

        assert_eq!(summary.type_count, 4);
        assert_eq!(summary.kind_counts.get(&BtfKind::Int), Some(&1));
        assert_eq!(summary.kind_counts.get(&BtfKind::Typedef), Some(&1));
        assert_eq!(summary.kind_counts.get(&BtfKind::Struct), Some(&1));
        assert_eq!(summary.kind_counts.get(&BtfKind::Func), Some(&1));
        assert_eq!(summary.named_types.len(), 4);
        assert_eq!(
            summary.top_level_items[2].display,
            "STRUCT 3 foo size=4 members=1"
        );
    }

    #[test]
    fn rejects_truncated_blobs() {
        let error = parse_btf_summary(&[0x9f, 0xeb, 0x01]).unwrap_err();
        assert!(error.to_string().contains("failed to parse BTF summary"));
    }

    fn sample_btf_blob() -> Vec<u8> {
        let mut types = Vec::new();
        push_type(&mut types, 1, 1, 0, 4, &[0, 0, 0, 32]);
        push_type(&mut types, 5, 8, 0, 1, &[]);
        push_type(
            &mut types,
            9,
            4,
            1,
            4,
            &[13, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
        );
        push_type(&mut types, 19, 12, 0, 7, &[]);

        let strings = b"\0int\0u32\0foo\0field\0demo\0".to_vec();
        let mut raw = Vec::new();
        raw.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        raw.push(1);
        raw.push(0);
        raw.extend_from_slice(&(24u32).to_le_bytes());
        raw.extend_from_slice(&(0u32).to_le_bytes());
        raw.extend_from_slice(&(types.len() as u32).to_le_bytes());
        raw.extend_from_slice(&(types.len() as u32).to_le_bytes());
        raw.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        raw.extend_from_slice(&types);
        raw.extend_from_slice(&strings);
        raw
    }

    fn push_type(
        out: &mut Vec<u8>,
        name_off: u32,
        kind: u32,
        vlen: u16,
        size_or_type: u32,
        extra: &[u8],
    ) {
        out.extend_from_slice(&name_off.to_le_bytes());
        let info = ((kind & 0x1f) << 24) | u32::from(vlen);
        out.extend_from_slice(&info.to_le_bytes());
        out.extend_from_slice(&size_or_type.to_le_bytes());
        out.extend_from_slice(extra);
    }
}
