//! BTF-aware decoded map entry representations.

use crate::{BpfType, MapEntries, MapId};

/// A decoded read-only snapshot of map entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedMapEntries {
    /// The map identifier used to load these entries.
    pub map_id: MapId,
    /// The map type label.
    pub map_type: BpfType,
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
