#![deny(missing_docs)]

//! Core domain model and snapshot loading for `bpfui`.

#[cfg(not(target_os = "linux"))]
compile_error!("bpfui-core only supports Linux hosts and targets");

mod btf;
mod error;
mod linux;
mod map_decode;
mod map_entries;
mod model;
mod snapshot;
mod stats;

pub use btf::{
    parse_btf_summary, parse_btf_types, render_btf_c_declarations, summarize_types, BtfArray,
    BtfComposite, BtfDatasec, BtfDatasecVar, BtfDeclTag, BtfEnum, BtfEnum64, BtfEnum64Member,
    BtfEnumMember, BtfFloat, BtfFunc, BtfFuncProto, BtfFwd, BtfInt, BtfKind, BtfMember, BtfParam,
    BtfRenderRoot, BtfSummary, BtfType, BtfTypeData, BtfTypeIdRef, BtfTypeSummary, BtfVar,
};
pub use error::{Error, Result};
pub use map_decode::{
    decode_map_entries, DecodedArray, DecodedBytes, DecodedComposite, DecodedDatasec, DecodedEnum,
    DecodedField, DecodedMapEntries, DecodedMapEntry, DecodedPointer, DecodedScalar, DecodedValue,
};
pub use map_entries::{MapEntries, MapEntry, MapEntryValue};
pub use model::{
    Attachment, AttachmentId, AttachmentKind, BpfType, Btf, BtfId, BtfOwnerKind, EntityId, Link,
    LinkId, Map, MapId, Program, ProgramId,
};
pub use snapshot::{Collection, Snapshot};
pub use stats::{
    derive_program_metrics, snapshot_program_runtime_stats, ProgramMetrics, ProgramRuntimeStats,
    RuntimeStatsGuard,
};
