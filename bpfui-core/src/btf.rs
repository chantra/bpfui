//! Native parsing, summarization, and rendering for raw BTF blobs.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Btf, Error, Result};

const BTF_MAGIC: u16 = 0xeb9f;
const BTF_MIN_HEADER_LEN: usize = 24;
const C_INDENT: &str = "    ";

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

/// A fully parsed BTF type record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfType {
    /// Numeric type id.
    pub id: u32,
    /// Parsed BTF kind.
    pub kind: BtfKind,
    /// Type name if present.
    pub name: Option<String>,
    /// Typed payload for the record.
    pub data: BtfTypeData,
}

/// Typed BTF payloads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BtfTypeData {
    /// Integer type definition.
    Int(BtfInt),
    /// Pointer target.
    Ptr(BtfTypeIdRef),
    /// Array description.
    Array(BtfArray),
    /// Struct definition.
    Struct(BtfComposite),
    /// Union definition.
    Union(BtfComposite),
    /// Enum definition.
    Enum(BtfEnum),
    /// 64-bit enum definition.
    Enum64(BtfEnum64),
    /// Forward declaration.
    Fwd(BtfFwd),
    /// Typedef alias.
    Typedef(BtfTypeIdRef),
    /// Volatile qualifier.
    Volatile(BtfTypeIdRef),
    /// Const qualifier.
    Const(BtfTypeIdRef),
    /// Restrict qualifier.
    Restrict(BtfTypeIdRef),
    /// Function declaration.
    Func(BtfFunc),
    /// Function prototype.
    FuncProto(BtfFuncProto),
    /// Variable definition.
    Var(BtfVar),
    /// Data section definition.
    Datasec(BtfDatasec),
    /// Float definition.
    Float(BtfFloat),
    /// Declaration tag.
    DeclTag(BtfDeclTag),
    /// Type tag.
    TypeTag(BtfTypeIdRef),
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

/// Integer type description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfInt {
    /// Byte size of the integer.
    pub size: u32,
    /// Bit offset in the original declaration.
    pub bits_offset: u8,
    /// Number of bits used by the integer.
    pub nr_bits: u8,
    /// Raw BTF integer encoding.
    pub encoding: u8,
}

/// Reference to another BTF type id.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfTypeIdRef {
    /// Referenced type id.
    pub type_id: u32,
}

/// Array description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfArray {
    /// Element type id.
    pub type_id: u32,
    /// Index type id.
    pub index_type_id: u32,
    /// Number of array elements.
    pub nr_elems: u32,
}

/// Struct or union member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfMember {
    /// Member name when present.
    pub name: Option<String>,
    /// Member type id.
    pub type_id: u32,
    /// Bit offset of the member.
    pub bits_offset: u32,
}

/// Struct or union description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfComposite {
    /// Size in bytes.
    pub size: u32,
    /// Members in declaration order.
    pub members: Vec<BtfMember>,
}

/// Enum member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfEnumMember {
    /// Member name.
    pub name: String,
    /// Signed value.
    pub value: i32,
}

/// Enum description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfEnum {
    /// Byte size of the enum storage.
    pub size: u32,
    /// Enum members.
    pub members: Vec<BtfEnumMember>,
}

/// 64-bit enum member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfEnum64Member {
    /// Member name.
    pub name: String,
    /// 64-bit value.
    pub value: u64,
}

/// 64-bit enum description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfEnum64 {
    /// Byte size of the enum storage.
    pub size: u32,
    /// Enum members.
    pub members: Vec<BtfEnum64Member>,
}

/// Forward declaration description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfFwd {
    /// Raw forward kind flag.
    pub fwd_kind: u32,
}

/// Function description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfFunc {
    /// Function prototype type id.
    pub proto_type_id: u32,
    /// Raw linkage value.
    pub linkage: u32,
}

/// Function parameter description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfParam {
    /// Parameter name when present.
    pub name: Option<String>,
    /// Parameter type id.
    pub type_id: u32,
}

/// Function prototype description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfFuncProto {
    /// Return type id.
    pub ret_type_id: u32,
    /// Function parameters.
    pub params: Vec<BtfParam>,
}

/// Variable description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfVar {
    /// Variable type id.
    pub type_id: u32,
    /// Raw linkage value.
    pub linkage: u32,
}

/// Data section variable description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfDatasecVar {
    /// Variable type id.
    pub type_id: u32,
    /// Offset within the data section.
    pub offset: u32,
    /// Variable size in bytes.
    pub size: u32,
}

/// Data section description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfDatasec {
    /// Total size in bytes.
    pub size: u32,
    /// Variables in the data section.
    pub vars: Vec<BtfDatasecVar>,
}

/// Float description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfFloat {
    /// Size in bytes.
    pub size: u32,
}

/// Declaration tag description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtfDeclTag {
    /// Referenced type id.
    pub type_id: u32,
    /// Component index.
    pub component_idx: i32,
}

/// Root selection for C declaration rendering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BtfRenderRoot {
    /// Render a specific type id and its dependencies.
    TypeId(u32),
    /// Render a named function and its dependencies.
    Function(String),
    /// Render a function by type id and its dependencies.
    FunctionId(u32),
    /// Render a named datasec and its dependencies.
    Datasec(String),
    /// Render a datasec by type id and its dependencies.
    DatasecId(u32),
    /// Pick the most useful named root automatically.
    AutoPrimary,
}

/// Parses a raw BTF blob into structured BTF types.
pub fn parse_btf_types(raw: &[u8]) -> Result<Vec<BtfType>> {
    let (type_section, strings) = parse_sections(raw)?;
    let mut cursor = 0usize;
    let mut type_id = 1u32;
    let mut types = Vec::new();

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
        let extra = &type_section[cursor + 12..cursor + 12 + extra_len];
        let name = read_btf_string(strings, name_off)?;
        let data = parse_type_data(kind, size_or_type, vlen, extra, strings)?;

        types.push(BtfType {
            id: type_id,
            kind,
            name,
            data,
        });

        cursor += 12 + extra_len;
        type_id += 1;
    }

    Ok(types)
}

/// Parses a raw BTF blob into a compact summary for browsing.
pub fn parse_btf_summary(raw: &[u8]) -> Result<BtfSummary> {
    summarize_types(&parse_btf_types(raw)?)
}

/// Builds a summary from already parsed BTF types.
pub fn summarize_types(types: &[BtfType]) -> Result<BtfSummary> {
    let mut kind_counts = BTreeMap::new();
    let mut named_types = Vec::new();
    let mut top_level_items = Vec::new();

    for item in types {
        *kind_counts.entry(item.kind).or_insert(0) += 1;
        let summary = BtfTypeSummary {
            id: item.id,
            kind: item.kind,
            name: item.name.clone(),
            display: format_type_summary(item),
        };
        if item.name.is_some() {
            named_types.push(summary.clone());
        }
        top_level_items.push(summary);
    }

    Ok(BtfSummary {
        type_count: types.len(),
        kind_counts,
        named_types,
        top_level_items,
    })
}

/// Renders a selected BTF root and its dependency closure as C declarations.
pub fn render_btf_c_declarations(btf: &Btf, root: BtfRenderRoot) -> Result<Vec<String>> {
    let types = btf
        .parsed_types
        .as_ref()
        .ok_or_else(|| Error::Query("BTF parsed types are unavailable".into()))?;
    let types_by_id: BTreeMap<u32, &BtfType> = types.iter().map(|item| (item.id, item)).collect();
    let root_id = resolve_render_root(types, &root)
        .ok_or_else(|| Error::Query("no renderable BTF declaration root found".into()))?;

    let mut state = RenderState::default();
    collect_render_declarations(root_id, &types_by_id, &mut state)?;
    if let Some(function_decl) = render_function_declaration(root_id, &types_by_id)? {
        state.functions.push(function_decl);
    }

    let mut lines = Vec::new();
    append_group(&mut lines, &state.typedefs);
    append_group(&mut lines, &state.enums);
    append_group(&mut lines, &state.forwards);
    append_group(&mut lines, &state.composites);
    append_group(&mut lines, &state.vars);
    append_group(&mut lines, &state.functions);
    if lines.is_empty() {
        return Err(Error::Query(
            "no renderable BTF declarations were produced".into(),
        ));
    }
    Ok(lines)
}

fn append_group(lines: &mut Vec<String>, group: &[String]) {
    if group.is_empty() {
        return;
    }
    if !lines.is_empty() {
        lines.push(String::new());
    }
    for (index, declaration) in group.iter().enumerate() {
        if index > 0 {
            lines.push(String::new());
        }
        lines.extend(declaration.lines().map(str::to_owned));
    }
}

#[derive(Default)]
struct RenderState {
    visiting: BTreeSet<u32>,
    emitted: BTreeSet<u32>,
    typedefs: Vec<String>,
    enums: Vec<String>,
    forwards: Vec<String>,
    composites: Vec<String>,
    vars: Vec<String>,
    functions: Vec<String>,
}

fn collect_render_declarations(
    type_id: u32,
    types_by_id: &BTreeMap<u32, &BtfType>,
    state: &mut RenderState,
) -> Result<()> {
    if state.emitted.contains(&type_id) || state.visiting.contains(&type_id) {
        return Ok(());
    }

    let Some(item) = types_by_id.get(&type_id) else {
        return Ok(());
    };
    state.visiting.insert(type_id);

    match &item.data {
        BtfTypeData::Typedef(inner)
        | BtfTypeData::Volatile(inner)
        | BtfTypeData::Const(inner)
        | BtfTypeData::Restrict(inner)
        | BtfTypeData::TypeTag(inner)
        | BtfTypeData::Ptr(inner) => {
            collect_render_declarations(inner.type_id, types_by_id, state)?;
        }
        BtfTypeData::Array(array) => {
            collect_render_declarations(array.type_id, types_by_id, state)?;
        }
        BtfTypeData::Struct(composite) | BtfTypeData::Union(composite) => {
            for member in &composite.members {
                collect_render_declarations(member.type_id, types_by_id, state)?;
            }
        }
        BtfTypeData::Func(func) => {
            collect_render_declarations(func.proto_type_id, types_by_id, state)?;
        }
        BtfTypeData::FuncProto(proto) => {
            collect_render_declarations(proto.ret_type_id, types_by_id, state)?;
            for param in &proto.params {
                collect_render_declarations(param.type_id, types_by_id, state)?;
            }
        }
        BtfTypeData::Var(var) => {
            collect_render_declarations(var.type_id, types_by_id, state)?;
        }
        BtfTypeData::Datasec(datasec) => {
            for var in &datasec.vars {
                collect_render_declarations(var.type_id, types_by_id, state)?;
            }
        }
        BtfTypeData::DeclTag(tag) => {
            collect_render_declarations(tag.type_id, types_by_id, state)?;
        }
        BtfTypeData::Int(_)
        | BtfTypeData::Enum(_)
        | BtfTypeData::Enum64(_)
        | BtfTypeData::Fwd(_)
        | BtfTypeData::Float(_) => {}
    }

    match &item.data {
        BtfTypeData::Typedef(inner) => {
            if let Some(name) = &item.name {
                let ty = render_type_expr(inner.type_id, types_by_id, None)?;
                state.typedefs.push(format!("typedef {ty} {name};"));
            }
            state.emitted.insert(type_id);
        }
        BtfTypeData::Enum(enum_type) => {
            if item.name.is_some() {
                state
                    .enums
                    .push(render_enum(item, &enum_type.members, enum_type.size));
            }
            state.emitted.insert(type_id);
        }
        BtfTypeData::Enum64(enum_type) => {
            if item.name.is_some() {
                state
                    .enums
                    .push(render_enum64(item, &enum_type.members, enum_type.size));
            }
            state.emitted.insert(type_id);
        }
        BtfTypeData::Fwd(fwd) => {
            if let Some(decl) = render_forward_declaration(item, fwd) {
                state.forwards.push(decl);
            }
            state.emitted.insert(type_id);
        }
        BtfTypeData::Struct(composite) | BtfTypeData::Union(composite) => {
            if should_emit_top_level_composite(item) {
                state
                    .composites
                    .push(render_composite(item, composite, types_by_id)?);
            }
            state.emitted.insert(type_id);
        }
        BtfTypeData::Var(var) => {
            if let Some(name) = &item.name {
                let decl = render_type_expr(var.type_id, types_by_id, Some(name))?;
                state.vars.push(format!("{decl};"));
            }
            state.emitted.insert(type_id);
        }
        BtfTypeData::Datasec(datasec) => {
            if let Some(name) = &item.name {
                state
                    .vars
                    .push(format!("/* datasec {name} size={} */", datasec.size));
            }
            state.emitted.insert(type_id);
        }
        BtfTypeData::Func(_)
        | BtfTypeData::FuncProto(_)
        | BtfTypeData::Int(_)
        | BtfTypeData::Ptr(_)
        | BtfTypeData::Array(_)
        | BtfTypeData::Volatile(_)
        | BtfTypeData::Const(_)
        | BtfTypeData::Restrict(_)
        | BtfTypeData::Float(_)
        | BtfTypeData::DeclTag(_)
        | BtfTypeData::TypeTag(_) => {
            state.emitted.insert(type_id);
        }
    }

    state.visiting.remove(&type_id);
    Ok(())
}

fn resolve_render_root(types: &[BtfType], root: &BtfRenderRoot) -> Option<u32> {
    match root {
        BtfRenderRoot::TypeId(id)
        | BtfRenderRoot::FunctionId(id)
        | BtfRenderRoot::DatasecId(id) => Some(*id),
        BtfRenderRoot::Function(name) => find_named_kind(types, BtfKind::Func, name),
        BtfRenderRoot::Datasec(name) => find_named_kind(types, BtfKind::Datasec, name),
        BtfRenderRoot::AutoPrimary => first_named_kind(types, BtfKind::Func)
            .or_else(|| first_named_kind(types, BtfKind::Datasec))
            .or_else(|| first_named_kind(types, BtfKind::Var))
            .or_else(|| first_named_kind(types, BtfKind::Struct))
            .or_else(|| first_named_kind(types, BtfKind::Union))
            .or_else(|| first_named_kind(types, BtfKind::Typedef)),
    }
}

fn find_named_kind(types: &[BtfType], kind: BtfKind, name: &str) -> Option<u32> {
    types
        .iter()
        .find(|item| item.kind == kind && item.name.as_deref() == Some(name))
        .map(|item| item.id)
}

fn first_named_kind(types: &[BtfType], kind: BtfKind) -> Option<u32> {
    types
        .iter()
        .find(|item| item.kind == kind && item.name.as_deref().is_some_and(|name| name != "(anon)"))
        .map(|item| item.id)
}

fn render_function_declaration(
    type_id: u32,
    types_by_id: &BTreeMap<u32, &BtfType>,
) -> Result<Option<String>> {
    let Some(item) = types_by_id.get(&type_id) else {
        return Ok(None);
    };
    let BtfTypeData::Func(func) = &item.data else {
        return Ok(None);
    };
    let func_name = item.name.clone().unwrap_or_else(|| format!("fn_{type_id}"));
    let Some(proto_type) = types_by_id.get(&func.proto_type_id) else {
        return Ok(None);
    };
    let BtfTypeData::FuncProto(proto) = &proto_type.data else {
        return Ok(None);
    };

    let ret = render_type_expr(proto.ret_type_id, types_by_id, None)?;
    let params = if proto.params.is_empty() {
        "void".into()
    } else {
        proto
            .params
            .iter()
            .enumerate()
            .map(|(index, param)| {
                let name = param.name.clone().unwrap_or_else(|| format!("arg{index}"));
                render_type_expr(param.type_id, types_by_id, Some(&name))
            })
            .collect::<Result<Vec<_>>>()?
            .join(", ")
    };

    Ok(Some(format!("{ret} {func_name}({params});")))
}

fn render_composite(
    item: &BtfType,
    composite: &BtfComposite,
    types_by_id: &BTreeMap<u32, &BtfType>,
) -> Result<String> {
    let kind = if item.kind == BtfKind::Union {
        "union"
    } else {
        "struct"
    };
    let mut lines = Vec::new();
    let header = if let Some(name) = &item.name {
        format!("{kind} {name} {{")
    } else {
        format!("{kind} {{")
    };
    lines.push(header);
    lines.extend(indent_block(
        render_composite_body(composite, types_by_id)?,
        C_INDENT,
    ));

    let footer = if item.name.is_some() { "};" } else { "}" };
    lines.push(footer.into());
    Ok(lines.join("\n"))
}

fn render_enum(item: &BtfType, members: &[BtfEnumMember], _size: u32) -> String {
    let header = item
        .name
        .as_deref()
        .map(|name| format!("enum {name} {{"))
        .unwrap_or_else(|| "enum {".into());
    let mut lines = vec![header];
    for member in members {
        lines.push(format!("{C_INDENT}{} = {},", member.name, member.value));
    }
    lines.push("};".into());
    lines.join("\n")
}

fn render_enum64(item: &BtfType, members: &[BtfEnum64Member], _size: u32) -> String {
    let header = item
        .name
        .as_deref()
        .map(|name| format!("enum {name} {{"))
        .unwrap_or_else(|| "enum {".into());
    let mut lines = vec![header];
    for member in members {
        lines.push(format!("{C_INDENT}{} = {},", member.name, member.value));
    }
    lines.push("};".into());
    lines.join("\n")
}

fn render_forward_declaration(item: &BtfType, fwd: &BtfFwd) -> Option<String> {
    let name = item.name.as_deref()?;
    if name.is_empty() || name == "(anon)" {
        return None;
    }

    let kind = if fwd.fwd_kind == 1 { "union" } else { "struct" };
    Some(format!("{kind} {name};"))
}

fn render_composite_body(
    composite: &BtfComposite,
    types_by_id: &BTreeMap<u32, &BtfType>,
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for member in &composite.members {
        lines.extend(render_member_lines(
            member.type_id,
            member.name.as_deref(),
            types_by_id,
        )?);
    }
    Ok(lines)
}

fn render_member_lines(
    type_id: u32,
    member_name: Option<&str>,
    types_by_id: &BTreeMap<u32, &BtfType>,
) -> Result<Vec<String>> {
    let Some(item) = types_by_id.get(&type_id) else {
        return Ok(vec![format!("{};", member_name.unwrap_or("field"))]);
    };
    match &item.data {
        BtfTypeData::Struct(composite) | BtfTypeData::Union(composite) if item.name.is_none() => {
            if member_name.is_none() && should_flatten_inline_composite(composite, types_by_id)? {
                return render_composite_body(composite, types_by_id);
            }
            let kind = if item.kind == BtfKind::Union {
                "union"
            } else {
                "struct"
            };
            let mut lines = vec![format!("{kind} {{")];
            lines.extend(indent_block(
                render_composite_body(composite, types_by_id)?,
                C_INDENT,
            ));
            let suffix = member_name
                .map(|name| format!("}} {name};"))
                .unwrap_or_else(|| "};".into());
            lines.push(suffix);
            Ok(lines)
        }
        _ => Ok(vec![format!(
            "{};",
            render_type_expr(type_id, types_by_id, member_name)?
        )]),
    }
}

fn indent_block(lines: Vec<String>, indent: &str) -> Vec<String> {
    lines
        .into_iter()
        .map(|line| format!("{indent}{line}"))
        .collect::<Vec<_>>()
}

fn should_emit_top_level_composite(item: &BtfType) -> bool {
    item.name
        .as_deref()
        .is_some_and(|name| !name.is_empty() && name != "(anon)")
}

fn should_flatten_inline_composite(
    composite: &BtfComposite,
    _types_by_id: &BTreeMap<u32, &BtfType>,
) -> Result<bool> {
    Ok(composite.members.len() == 1)
}

fn render_type_expr(
    type_id: u32,
    types_by_id: &BTreeMap<u32, &BtfType>,
    declarator: Option<&str>,
) -> Result<String> {
    let Some(item) = types_by_id.get(&type_id) else {
        return Ok(declarator.unwrap_or("void").into());
    };

    match &item.data {
        BtfTypeData::Int(_)
        | BtfTypeData::Float(_)
        | BtfTypeData::Enum(_)
        | BtfTypeData::Enum64(_) => {
            let base = render_named_base(item);
            Ok(attach_declarator(base, declarator))
        }
        BtfTypeData::Typedef(_)
        | BtfTypeData::Fwd(_)
        | BtfTypeData::Struct(_)
        | BtfTypeData::Union(_) => {
            let base = render_named_base(item);
            Ok(attach_declarator(base, declarator))
        }
        BtfTypeData::Ptr(inner) => {
            let next = match declarator {
                Some(current) => format!("*{current}"),
                None => "*".into(),
            };
            render_type_expr(inner.type_id, types_by_id, Some(&next))
        }
        BtfTypeData::Array(array) => {
            let next = match declarator {
                Some(current) => format!("{current}[{}]", array.nr_elems),
                None => format!("[{}]", array.nr_elems),
            };
            render_type_expr(array.type_id, types_by_id, Some(&next))
        }
        BtfTypeData::Volatile(inner) => {
            prepend_qualifier("volatile", inner.type_id, declarator, types_by_id)
        }
        BtfTypeData::Const(inner) => {
            prepend_qualifier("const", inner.type_id, declarator, types_by_id)
        }
        BtfTypeData::Restrict(inner) => {
            prepend_qualifier("restrict", inner.type_id, declarator, types_by_id)
        }
        BtfTypeData::TypeTag(inner) => render_type_expr(inner.type_id, types_by_id, declarator),
        BtfTypeData::Func(_)
        | BtfTypeData::FuncProto(_)
        | BtfTypeData::Var(_)
        | BtfTypeData::Datasec(_)
        | BtfTypeData::DeclTag(_) => Ok(attach_declarator("void".into(), declarator)),
    }
}

fn prepend_qualifier(
    qualifier: &str,
    type_id: u32,
    declarator: Option<&str>,
    types_by_id: &BTreeMap<u32, &BtfType>,
) -> Result<String> {
    let rendered = render_type_expr(type_id, types_by_id, declarator)?;
    if rendered.starts_with(qualifier) {
        Ok(rendered)
    } else {
        Ok(format!("{qualifier} {rendered}"))
    }
}

fn attach_declarator(base: String, declarator: Option<&str>) -> String {
    match declarator {
        Some(declarator) if !declarator.is_empty() => {
            let glue = if declarator.starts_with('[') { "" } else { " " };
            format!("{base}{glue}{declarator}")
        }
        _ => base,
    }
}

fn render_named_base(item: &BtfType) -> String {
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
        _ => item.name.clone().unwrap_or_else(|| "void".into()),
    }
}

fn format_type_summary(item: &BtfType) -> String {
    let label = item.name.as_deref().unwrap_or("(anon)");
    match &item.data {
        BtfTypeData::Int(int_type) => {
            format!("{} {} {} size={}", item.kind, item.id, label, int_type.size)
        }
        BtfTypeData::Ptr(inner) => {
            format!("{} {} {} -> {}", item.kind, item.id, label, inner.type_id)
        }
        BtfTypeData::Array(_) => format!("{} {} {}", item.kind, item.id, label),
        BtfTypeData::Struct(composite) | BtfTypeData::Union(composite) => format!(
            "{} {} {} size={} members={}",
            item.kind,
            item.id,
            label,
            composite.size,
            composite.members.len()
        ),
        BtfTypeData::Enum(enum_type) => format!(
            "{} {} {} entries={}",
            item.kind,
            item.id,
            label,
            enum_type.members.len()
        ),
        BtfTypeData::Enum64(enum_type) => format!(
            "{} {} {} entries={}",
            item.kind,
            item.id,
            label,
            enum_type.members.len()
        ),
        BtfTypeData::Fwd(_) => format!("{} {} {}", item.kind, item.id, label),
        BtfTypeData::Typedef(inner)
        | BtfTypeData::Volatile(inner)
        | BtfTypeData::Const(inner)
        | BtfTypeData::Restrict(inner)
        | BtfTypeData::TypeTag(inner) => {
            format!("{} {} {} -> {}", item.kind, item.id, label, inner.type_id)
        }
        BtfTypeData::Func(func) => format!(
            "{} {} {} -> proto {}",
            item.kind, item.id, label, func.proto_type_id
        ),
        BtfTypeData::FuncProto(proto) => format!(
            "{} {} {} params={}",
            item.kind,
            item.id,
            label,
            proto.params.len()
        ),
        BtfTypeData::Var(var) => {
            format!("{} {} {} -> {}", item.kind, item.id, label, var.type_id)
        }
        BtfTypeData::Datasec(datasec) => format!(
            "{} {} {} size={} vars={}",
            item.kind,
            item.id,
            label,
            datasec.size,
            datasec.vars.len()
        ),
        BtfTypeData::Float(float_type) => {
            format!(
                "{} {} {} size={}",
                item.kind, item.id, label, float_type.size
            )
        }
        BtfTypeData::DeclTag(_) => format!("{} {} {}", item.kind, item.id, label),
    }
}

fn parse_sections(raw: &[u8]) -> Result<(&[u8], &[u8])> {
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

    Ok((&raw[type_start..type_end], &raw[str_start..str_end]))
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

fn parse_type_data(
    kind: BtfKind,
    size_or_type: u32,
    vlen: usize,
    extra: &[u8],
    strings: &[u8],
) -> Result<BtfTypeData> {
    Ok(match kind {
        BtfKind::Int => {
            let encoding = read_u32(extra, 0)?;
            BtfTypeData::Int(BtfInt {
                size: size_or_type,
                bits_offset: ((encoding >> 16) & 0xff) as u8,
                nr_bits: (encoding & 0xff) as u8,
                encoding: ((encoding >> 24) & 0x0f) as u8,
            })
        }
        BtfKind::Ptr => BtfTypeData::Ptr(BtfTypeIdRef {
            type_id: size_or_type,
        }),
        BtfKind::Array => BtfTypeData::Array(BtfArray {
            type_id: read_u32(extra, 0)?,
            index_type_id: read_u32(extra, 4)?,
            nr_elems: read_u32(extra, 8)?,
        }),
        BtfKind::Struct | BtfKind::Union => {
            let mut members = Vec::with_capacity(vlen);
            for index in 0..vlen {
                let offset = index * 12;
                members.push(BtfMember {
                    name: read_btf_string(strings, read_u32(extra, offset)? as usize)?,
                    type_id: read_u32(extra, offset + 4)?,
                    bits_offset: read_u32(extra, offset + 8)?,
                });
            }
            let composite = BtfComposite {
                size: size_or_type,
                members,
            };
            if kind == BtfKind::Struct {
                BtfTypeData::Struct(composite)
            } else {
                BtfTypeData::Union(composite)
            }
        }
        BtfKind::Enum => {
            let mut members = Vec::with_capacity(vlen);
            for index in 0..vlen {
                let offset = index * 8;
                members.push(BtfEnumMember {
                    name: read_btf_string(strings, read_u32(extra, offset)? as usize)?
                        .unwrap_or_else(|| "(anon)".into()),
                    value: read_u32(extra, offset + 4)? as i32,
                });
            }
            BtfTypeData::Enum(BtfEnum {
                size: size_or_type,
                members,
            })
        }
        BtfKind::Fwd => BtfTypeData::Fwd(BtfFwd {
            fwd_kind: size_or_type,
        }),
        BtfKind::Typedef => BtfTypeData::Typedef(BtfTypeIdRef {
            type_id: size_or_type,
        }),
        BtfKind::Volatile => BtfTypeData::Volatile(BtfTypeIdRef {
            type_id: size_or_type,
        }),
        BtfKind::Const => BtfTypeData::Const(BtfTypeIdRef {
            type_id: size_or_type,
        }),
        BtfKind::Restrict => BtfTypeData::Restrict(BtfTypeIdRef {
            type_id: size_or_type,
        }),
        BtfKind::Func => BtfTypeData::Func(BtfFunc {
            proto_type_id: size_or_type,
            linkage: vlen as u32,
        }),
        BtfKind::FuncProto => {
            let mut params = Vec::with_capacity(vlen);
            for index in 0..vlen {
                let offset = index * 8;
                params.push(BtfParam {
                    name: read_btf_string(strings, read_u32(extra, offset)? as usize)?,
                    type_id: read_u32(extra, offset + 4)?,
                });
            }
            BtfTypeData::FuncProto(BtfFuncProto {
                ret_type_id: size_or_type,
                params,
            })
        }
        BtfKind::Var => BtfTypeData::Var(BtfVar {
            type_id: size_or_type,
            linkage: read_u32(extra, 0)?,
        }),
        BtfKind::Datasec => {
            let mut vars = Vec::with_capacity(vlen);
            for index in 0..vlen {
                let offset = index * 12;
                vars.push(BtfDatasecVar {
                    type_id: read_u32(extra, offset)?,
                    offset: read_u32(extra, offset + 4)?,
                    size: read_u32(extra, offset + 8)?,
                });
            }
            BtfTypeData::Datasec(BtfDatasec {
                size: size_or_type,
                vars,
            })
        }
        BtfKind::Float => BtfTypeData::Float(BtfFloat { size: size_or_type }),
        BtfKind::DeclTag => BtfTypeData::DeclTag(BtfDeclTag {
            type_id: size_or_type,
            component_idx: read_u32(extra, 4)? as i32,
        }),
        BtfKind::TypeTag => BtfTypeData::TypeTag(BtfTypeIdRef {
            type_id: size_or_type,
        }),
        BtfKind::Enum64 => {
            let mut members = Vec::with_capacity(vlen);
            for index in 0..vlen {
                let offset = index * 12;
                let low = read_u32(extra, offset + 4)? as u64;
                let high = read_u32(extra, offset + 8)? as u64;
                members.push(BtfEnum64Member {
                    name: read_btf_string(strings, read_u32(extra, offset)? as usize)?
                        .unwrap_or_else(|| "(anon)".into()),
                    value: (high << 32) | low,
                });
            }
            BtfTypeData::Enum64(BtfEnum64 {
                size: size_or_type,
                members,
            })
        }
    })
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
    use crate::{summarize_types, BtfOwnerKind};

    use super::{
        parse_btf_summary, parse_btf_types, render_btf_c_declarations, Btf, BtfArray, BtfComposite,
        BtfFunc, BtfFuncProto, BtfFwd, BtfInt, BtfKind, BtfMember, BtfParam, BtfRenderRoot,
        BtfType, BtfTypeData, BtfTypeIdRef, BTF_MAGIC,
    };

    #[test]
    fn parses_basic_kinds_from_a_valid_blob() {
        let raw = sample_btf_blob();
        let types = parse_btf_types(&raw).unwrap();
        let summary = parse_btf_summary(&raw).unwrap();

        assert_eq!(types.len(), 4);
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
    fn parses_function_proto_var_and_datasec_records() {
        let raw = render_sample_blob();
        let types = parse_btf_types(&raw).unwrap();

        assert!(matches!(types[2].kind, BtfKind::Ptr));
        assert!(matches!(types[3].kind, BtfKind::Struct));
        assert!(matches!(types[4].kind, BtfKind::FuncProto));
        assert!(matches!(types[5].kind, BtfKind::Func));
        assert!(matches!(types[6].kind, BtfKind::Var));
        assert!(matches!(types[7].kind, BtfKind::Datasec));
    }

    #[test]
    fn rejects_truncated_blobs() {
        let error = parse_btf_summary(&[0x9f, 0xeb, 0x01]).unwrap_err();
        assert!(error.to_string().contains("failed to parse BTF summary"));
    }

    #[test]
    fn renders_c_declarations_for_function_closure() {
        let btf = render_sample_btf();

        let rendered = render_btf_c_declarations(&btf, BtfRenderRoot::AutoPrimary).unwrap();
        let output = rendered.join("\n");

        assert!(output.contains("typedef unsigned int __u32;"));
        assert!(output.contains("struct foo {"));
        assert!(output.contains("__u32 field;"));
        assert!(output.contains("int demo_fn(struct foo *ctx);"));
    }

    #[test]
    fn renders_arrays_and_inline_unions() {
        let btf = render_union_btf();

        let rendered =
            render_btf_c_declarations(&btf, BtfRenderRoot::Function("demo_fn".into())).unwrap();
        let output = rendered.join("\n");
        assert!(output.contains("__u32 values[4];"));
        assert!(output.contains("int *sk;"));
        assert!(output.contains("int demo_fn(struct wrapper *ctx);"));
        assert!(!output.contains("union {"));
    }

    #[test]
    fn renders_c_output_without_tabs() {
        let btf = render_union_btf();

        let rendered = render_btf_c_declarations(&btf, BtfRenderRoot::Function("demo_fn".into()))
            .unwrap()
            .join("\n");

        assert!(!rendered.contains('\t'));
        assert!(rendered.contains("    int *sk;"));
    }

    #[test]
    fn keeps_blank_lines_between_top_level_declarations_only() {
        let btf = render_union_btf();
        let rendered =
            render_btf_c_declarations(&btf, BtfRenderRoot::Function("demo_fn".into())).unwrap();

        assert!(rendered
            .windows(2)
            .any(|lines| lines[0].starts_with("typedef") && lines[1].is_empty()));
        assert!(!rendered
            .windows(2)
            .any(|lines| lines[0].trim_end().ends_with('{') && lines[1].is_empty()));
    }

    #[test]
    fn omits_standalone_anonymous_helper_composites() {
        let btf = render_union_btf();
        let rendered =
            render_btf_c_declarations(&btf, BtfRenderRoot::Function("demo_fn".into())).unwrap();

        assert_eq!(
            rendered.first().map(String::as_str),
            Some("typedef unsigned int __u32;")
        );
        assert!(rendered.iter().any(|line| line == "struct wrapper {"));
        assert!(!rendered.iter().any(|line| line.trim() == "union {"));
        assert!(rendered.iter().any(|line| line.trim() == "int *sk;"));
    }

    #[test]
    fn emits_named_forward_declarations() {
        let parsed_types = vec![
            BtfType {
                id: 1,
                kind: BtfKind::Fwd,
                name: Some("sock".into()),
                data: BtfTypeData::Fwd(BtfFwd { fwd_kind: 0 }),
            },
            BtfType {
                id: 2,
                kind: BtfKind::Ptr,
                name: None,
                data: BtfTypeData::Ptr(BtfTypeIdRef { type_id: 1 }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Struct,
                name: Some("wrapper".into()),
                data: BtfTypeData::Struct(BtfComposite {
                    size: 8,
                    members: vec![BtfMember {
                        name: Some("sk".into()),
                        type_id: 2,
                        bits_offset: 0,
                    }],
                }),
            },
            BtfType {
                id: 4,
                kind: BtfKind::Ptr,
                name: None,
                data: BtfTypeData::Ptr(BtfTypeIdRef { type_id: 3 }),
            },
            BtfType {
                id: 5,
                kind: BtfKind::FuncProto,
                name: None,
                data: BtfTypeData::FuncProto(BtfFuncProto {
                    ret_type_id: 0,
                    params: vec![BtfParam {
                        name: Some("ctx".into()),
                        type_id: 4,
                    }],
                }),
            },
            BtfType {
                id: 6,
                kind: BtfKind::Func,
                name: Some("demo_fn".into()),
                data: BtfTypeData::Func(BtfFunc {
                    proto_type_id: 5,
                    linkage: 1,
                }),
            },
        ];
        let btf = btf_from_types(18, parsed_types);
        let rendered = render_btf_c_declarations(&btf, BtfRenderRoot::AutoPrimary).unwrap();
        let output = rendered.join("\n");

        assert!(output.contains("struct sock;"));
        assert!(output.contains("struct sock *sk;"));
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
        assemble_blob(types, strings)
    }

    fn render_sample_blob() -> Vec<u8> {
        let mut types = Vec::new();
        push_type(&mut types, 1, 1, 0, 4, &[0, 0, 0, 32]);
        push_type(&mut types, 5, 8, 0, 1, &[]);
        push_type(&mut types, 11, 2, 0, 4, &[]);
        push_type(
            &mut types,
            15,
            4,
            1,
            4,
            &[19, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0],
        );
        push_type(&mut types, 0, 13, 1, 1, &[23, 0, 0, 0, 3, 0, 0, 0]);
        push_type(&mut types, 31, 12, 0, 5, &[]);
        push_type(&mut types, 39, 14, 0, 4, &[1, 0, 0, 0]);
        push_type(
            &mut types,
            46,
            15,
            1,
            4,
            &[7, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0],
        );

        let strings = b"\0int\0__u32\0foo\0field\0ctx\0demo_fn\0demo_var\0.rodata\0".to_vec();
        assemble_blob(types, strings)
    }

    fn render_sample_btf() -> Btf {
        let parsed_types = vec![
            BtfType {
                id: 1,
                kind: BtfKind::Int,
                name: Some("int".into()),
                data: BtfTypeData::Int(BtfInt {
                    size: 4,
                    bits_offset: 0,
                    nr_bits: 32,
                    encoding: 1,
                }),
            },
            BtfType {
                id: 2,
                kind: BtfKind::Int,
                name: Some("unsigned int".into()),
                data: BtfTypeData::Int(BtfInt {
                    size: 4,
                    bits_offset: 0,
                    nr_bits: 32,
                    encoding: 0,
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Typedef,
                name: Some("__u32".into()),
                data: BtfTypeData::Typedef(BtfTypeIdRef { type_id: 2 }),
            },
            BtfType {
                id: 4,
                kind: BtfKind::Struct,
                name: Some("foo".into()),
                data: BtfTypeData::Struct(BtfComposite {
                    size: 4,
                    members: vec![BtfMember {
                        name: Some("field".into()),
                        type_id: 3,
                        bits_offset: 0,
                    }],
                }),
            },
            BtfType {
                id: 5,
                kind: BtfKind::Ptr,
                name: None,
                data: BtfTypeData::Ptr(BtfTypeIdRef { type_id: 4 }),
            },
            BtfType {
                id: 6,
                kind: BtfKind::FuncProto,
                name: None,
                data: BtfTypeData::FuncProto(BtfFuncProto {
                    ret_type_id: 1,
                    params: vec![BtfParam {
                        name: Some("ctx".into()),
                        type_id: 5,
                    }],
                }),
            },
            BtfType {
                id: 7,
                kind: BtfKind::Func,
                name: Some("demo_fn".into()),
                data: BtfTypeData::Func(BtfFunc {
                    proto_type_id: 6,
                    linkage: 1,
                }),
            },
        ];
        btf_from_types(16, parsed_types)
    }

    fn render_union_btf() -> Btf {
        let parsed_types = vec![
            BtfType {
                id: 1,
                kind: BtfKind::Int,
                name: Some("int".into()),
                data: BtfTypeData::Int(BtfInt {
                    size: 4,
                    bits_offset: 0,
                    nr_bits: 32,
                    encoding: 1,
                }),
            },
            BtfType {
                id: 2,
                kind: BtfKind::Int,
                name: Some("unsigned int".into()),
                data: BtfTypeData::Int(BtfInt {
                    size: 4,
                    bits_offset: 0,
                    nr_bits: 32,
                    encoding: 0,
                }),
            },
            BtfType {
                id: 3,
                kind: BtfKind::Typedef,
                name: Some("__u32".into()),
                data: BtfTypeData::Typedef(BtfTypeIdRef { type_id: 2 }),
            },
            BtfType {
                id: 4,
                kind: BtfKind::Array,
                name: None,
                data: BtfTypeData::Array(BtfArray {
                    type_id: 3,
                    index_type_id: 2,
                    nr_elems: 4,
                }),
            },
            BtfType {
                id: 5,
                kind: BtfKind::Ptr,
                name: None,
                data: BtfTypeData::Ptr(BtfTypeIdRef { type_id: 1 }),
            },
            BtfType {
                id: 6,
                kind: BtfKind::Union,
                name: None,
                data: BtfTypeData::Union(BtfComposite {
                    size: 8,
                    members: vec![BtfMember {
                        name: Some("sk".into()),
                        type_id: 5,
                        bits_offset: 0,
                    }],
                }),
            },
            BtfType {
                id: 7,
                kind: BtfKind::Struct,
                name: Some("wrapper".into()),
                data: BtfTypeData::Struct(BtfComposite {
                    size: 24,
                    members: vec![
                        BtfMember {
                            name: Some("values".into()),
                            type_id: 4,
                            bits_offset: 0,
                        },
                        BtfMember {
                            name: None,
                            type_id: 6,
                            bits_offset: 128,
                        },
                    ],
                }),
            },
            BtfType {
                id: 8,
                kind: BtfKind::Ptr,
                name: None,
                data: BtfTypeData::Ptr(BtfTypeIdRef { type_id: 7 }),
            },
            BtfType {
                id: 9,
                kind: BtfKind::FuncProto,
                name: None,
                data: BtfTypeData::FuncProto(BtfFuncProto {
                    ret_type_id: 1,
                    params: vec![BtfParam {
                        name: Some("ctx".into()),
                        type_id: 8,
                    }],
                }),
            },
            BtfType {
                id: 10,
                kind: BtfKind::Func,
                name: Some("demo_fn".into()),
                data: BtfTypeData::Func(BtfFunc {
                    proto_type_id: 9,
                    linkage: 1,
                }),
            },
        ];
        btf_from_types(17, parsed_types)
    }

    fn btf_from_types(id: u32, parsed_types: Vec<BtfType>) -> Btf {
        let summary = summarize_types(&parsed_types).unwrap();
        Btf {
            id: crate::BtfId(id),
            name: None,
            size: None,
            is_kernel: false,
            owner_kind: BtfOwnerKind::Program,
            owner_label: Some("demo [prog]".into()),
            summary: Some(summary),
            parsed_types: Some(parsed_types),
            program_ids: vec![],
            map_ids: vec![],
        }
    }

    fn assemble_blob(types: Vec<u8>, strings: Vec<u8>) -> Vec<u8> {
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
