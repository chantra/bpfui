#![deny(missing_docs)]

//! Core domain model and snapshot loading for `bpfui`.

mod error;
#[cfg(target_os = "linux")]
mod linux;
mod map_entries;
mod model;
mod snapshot;

pub use error::{Error, Result};
pub use map_entries::{MapEntries, MapEntry, MapEntryValue};
pub use model::{
    Attachment, AttachmentId, AttachmentKind, BpfType, Btf, BtfId, EntityId, Link, LinkId, Map,
    MapId, Program, ProgramId,
};
pub use snapshot::{Collection, Snapshot};
