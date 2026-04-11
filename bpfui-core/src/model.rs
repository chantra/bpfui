//! Domain entities exposed by `bpfui-core`.

use std::fmt;

use crate::{BtfSummary, BtfType, ProgramRuntimeStats};

/// Identifier of a BPF program.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ProgramId(pub u32);

/// Identifier of a BPF map.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MapId(pub u32);

/// Identifier of a BPF link.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LinkId(pub u32);

/// Identifier of a BTF object.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BtfId(pub u32);

/// Identifier of an attachment abstraction.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AttachmentId(pub u32);

/// A stable identifier spanning all supported entity types.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum EntityId {
    /// A program identifier.
    Program(ProgramId),
    /// A map identifier.
    Map(MapId),
    /// A link identifier.
    Link(LinkId),
    /// A BTF identifier.
    Btf(BtfId),
    /// An attachment identifier.
    Attachment(AttachmentId),
}

/// A small string wrapper for BPF and attachment kind names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BpfType(pub String);

impl fmt::Display for BpfType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A discovered BPF program and its resolved relationships.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    /// Program identifier.
    pub id: ProgramId,
    /// Program name.
    pub name: String,
    /// Program type as exposed by the kernel.
    pub kind: BpfType,
    /// Attach type when available.
    pub attach_type: Option<String>,
    /// Program tag when available.
    pub tag: Option<String>,
    /// Program owner UID.
    pub owner_uid: Option<u32>,
    /// BTF object used by this program.
    pub btf_id: Option<BtfId>,
    /// Best-effort bpffs pin path for this program.
    pub pin_path: Option<String>,
    /// Cumulative runtime stats when runtime accounting is enabled.
    pub runtime_stats: Option<ProgramRuntimeStats>,
    /// Related maps referenced by the program.
    pub map_ids: Vec<MapId>,
    /// Related links referencing the program.
    pub link_ids: Vec<LinkId>,
    /// Attachment abstractions inferred for the program.
    pub attachment_ids: Vec<AttachmentId>,
}

/// A discovered BPF map and its resolved relationships.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Map {
    /// Map identifier.
    pub id: MapId,
    /// Map name.
    pub name: String,
    /// Map type as exposed by the kernel.
    pub kind: BpfType,
    /// Key size in bytes.
    pub key_size: u32,
    /// Value size in bytes.
    pub value_size: u32,
    /// Maximum number of entries.
    pub max_entries: u32,
    /// Map flags.
    pub flags: u32,
    /// BTF object describing the map.
    pub btf_id: Option<BtfId>,
    /// BTF type id describing map keys when available.
    pub btf_key_type_id: Option<u32>,
    /// BTF type id describing map values when available.
    pub btf_value_type_id: Option<u32>,
    /// Best-effort bpffs pin path for this map.
    pub pin_path: Option<String>,
    /// Programs associated with the map.
    pub program_ids: Vec<ProgramId>,
}

/// A discovered BPF link.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Link {
    /// Link identifier.
    pub id: LinkId,
    /// Link type.
    pub kind: BpfType,
    /// Program attached by this link.
    pub program_id: Option<ProgramId>,
    /// Human-readable target information.
    pub target: Option<String>,
    /// Related attachment abstraction when one is inferred.
    pub attachment_id: Option<AttachmentId>,
    /// Best-effort bpffs pin path for this link.
    pub pin_path: Option<String>,
}

/// A discovered BTF object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Btf {
    /// BTF identifier.
    pub id: BtfId,
    /// BTF name if exposed.
    pub name: Option<String>,
    /// Total BTF object size.
    pub size: Option<u32>,
    /// Whether this is the kernel BTF object.
    pub is_kernel: bool,
    /// Ownership classification for this BTF object.
    pub owner_kind: BtfOwnerKind,
    /// Best-effort synthetic owner label for anonymous BTF objects.
    pub owner_label: Option<String>,
    /// Parsed summary for the raw BTF blob when available.
    pub summary: Option<BtfSummary>,
    /// Fully parsed BTF types when available.
    pub parsed_types: Option<Vec<BtfType>>,
    /// Programs that reference this BTF object.
    pub program_ids: Vec<ProgramId>,
    /// Maps that reference this BTF object.
    pub map_ids: Vec<MapId>,
}

/// Best-effort ownership classification for a BTF object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BtfOwnerKind {
    /// The kernel `vmlinux` BTF object.
    Kernel,
    /// Owned by one or more programs only.
    Program,
    /// Owned by one or more maps only.
    Map,
    /// Referenced by both programs and maps.
    Mixed,
    /// Not currently referenced by any known object.
    Unreferenced,
}

impl fmt::Display for BtfOwnerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel => write!(f, "kernel"),
            Self::Program => write!(f, "program-owned"),
            Self::Map => write!(f, "map-owned"),
            Self::Mixed => write!(f, "mixed"),
            Self::Unreferenced => write!(f, "unreferenced"),
        }
    }
}

/// Coarse-grained attachment categories used by the TUI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttachmentKind {
    /// A cgroup attachment.
    Cgroup,
    /// A network attachment.
    Network,
    /// A tracing-style attachment.
    Tracing,
    /// Any other attachment family.
    Other(String),
}

impl fmt::Display for AttachmentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cgroup => write!(f, "cgroup"),
            Self::Network => write!(f, "network"),
            Self::Tracing => write!(f, "tracing"),
            Self::Other(name) => name.fmt(f),
        }
    }
}

/// A navigable attachment abstraction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attachment {
    /// Attachment identifier.
    pub id: AttachmentId,
    /// Attachment family.
    pub kind: AttachmentKind,
    /// Human-readable label for the attachment.
    pub name: String,
    /// Human-readable target description.
    pub target: Option<String>,
    /// Program associated with this attachment.
    pub program_id: Option<ProgramId>,
    /// Link associated with this attachment.
    pub link_id: Option<LinkId>,
}
