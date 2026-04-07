//! Linux-specific inventory collection built on top of `libbpf-rs`.

use libbpf_rs::query::{
    BtfInfoIter, LinkInfoIter, LinkTypeInfo, MapInfoIter, ProgInfoIter, ProgInfoQueryOptions,
};

use crate::{
    Attachment, AttachmentId, AttachmentKind, BpfType, Btf, BtfId, Link, LinkId, Map, MapId,
    Program, ProgramId, Snapshot,
};

/// Loads a fully resolved snapshot from the running Linux system.
pub fn load_snapshot() -> crate::Result<Snapshot> {
    let programs: Vec<Program> =
        ProgInfoIter::with_query_opts(ProgInfoQueryOptions::default().include_map_ids(true))
            .map(program_from_info)
            .collect();
    let maps: Vec<Map> = MapInfoIter::default().map(map_from_info).collect();
    let links: Vec<Link> = LinkInfoIter::default().map(link_from_info).collect();
    let btf: Vec<Btf> = BtfInfoIter::default().map(btf_from_info).collect();

    let attachments = links.iter().filter_map(attachment_from_link).collect();

    Ok(Snapshot::from_parts(
        programs,
        maps,
        links,
        btf,
        attachments,
    ))
}

fn program_from_info(info: libbpf_rs::query::ProgramInfo) -> Program {
    Program {
        id: ProgramId(info.id),
        name: info
            .name
            .to_string_lossy()
            .trim_end_matches('\0')
            .to_owned(),
        kind: BpfType(format!("{:?}", info.ty).to_ascii_lowercase()),
        attach_type: None,
        tag: Some(format!("{:?}", info.tag)),
        owner_uid: Some(info.created_by_uid),
        btf_id: non_zero_btf_id(info.btf_id),
        map_ids: info.map_ids.into_iter().map(MapId).collect(),
        link_ids: Vec::new(),
        attachment_ids: Vec::new(),
    }
}

fn map_from_info(info: libbpf_rs::query::MapInfo) -> Map {
    Map {
        id: MapId(info.id),
        name: info
            .name
            .to_string_lossy()
            .trim_end_matches('\0')
            .to_owned(),
        kind: BpfType(format!("{:?}", info.ty).to_ascii_lowercase()),
        key_size: info.key_size,
        value_size: info.value_size,
        max_entries: info.max_entries,
        flags: info.map_flags,
        btf_id: non_zero_btf_id(info.btf_id),
        program_ids: Vec::new(),
    }
}

fn link_from_info(info: libbpf_rs::query::LinkInfo) -> Link {
    let attachment_id = AttachmentId(info.id);
    let target = target_from_link_type(&info.info);
    let kind = BpfType(link_kind_name(&info.info).to_string());

    Link {
        id: LinkId(info.id),
        kind,
        program_id: non_zero_program_id(info.prog_id),
        target,
        attachment_id: attachment_from_extra(&info.info).map(|_| attachment_id),
    }
}

fn btf_from_info(info: libbpf_rs::query::BtfInfo) -> Btf {
    let name = info
        .name
        .to_string_lossy()
        .trim_end_matches('\0')
        .to_owned();

    Btf {
        id: BtfId(info.id),
        name: (!name.is_empty()).then_some(name.clone()),
        size: Some(info.btf.len() as u32),
        is_kernel: name == "vmlinux",
        program_ids: Vec::new(),
        map_ids: Vec::new(),
    }
}

fn attachment_from_link(link: &Link) -> Option<Attachment> {
    let attachment_id = link.attachment_id?;
    let (kind, name) = attachment_from_kind(&link.kind.0);

    Some(Attachment {
        id: attachment_id,
        kind,
        name,
        target: link.target.clone(),
        program_id: link.program_id,
        link_id: Some(link.id),
    })
}

fn attachment_from_extra(extra: &LinkTypeInfo) -> Option<AttachmentKind> {
    match extra {
        LinkTypeInfo::Cgroup(_) => Some(AttachmentKind::Cgroup),
        LinkTypeInfo::Xdp(_)
        | LinkTypeInfo::Tcx(_)
        | LinkTypeInfo::NetNs(_)
        | LinkTypeInfo::Netfilter(_)
        | LinkTypeInfo::Netkit(_)
        | LinkTypeInfo::SockMap(_) => Some(AttachmentKind::Network),
        LinkTypeInfo::Tracing(_)
        | LinkTypeInfo::RawTracepoint(_)
        | LinkTypeInfo::PerfEvent(_)
        | LinkTypeInfo::KprobeMulti(_)
        | LinkTypeInfo::UprobeMulti(_) => Some(AttachmentKind::Tracing),
        _ => None,
    }
}

fn target_from_link_type(extra: &LinkTypeInfo) -> Option<String> {
    match extra {
        LinkTypeInfo::Cgroup(info) => Some(format!(
            "cgroup_id={} attach={:?}",
            info.cgroup_id, info.attach_type
        )),
        LinkTypeInfo::Xdp(info) => Some(format!("ifindex={}", info.ifindex)),
        LinkTypeInfo::NetNs(info) => Some(format!(
            "netns_ino={} attach={:?}",
            info.ino, info.attach_type
        )),
        LinkTypeInfo::Tcx(info) => Some(format!(
            "ifindex={} attach={:?}",
            info.ifindex, info.attach_type
        )),
        LinkTypeInfo::Tracing(info) => Some(format!(
            "attach={:?} target_obj_id={} target_btf_id={}",
            info.attach_type, info.target_obj_id, info.target_btf_id
        )),
        LinkTypeInfo::RawTracepoint(info) => Some(format!("tp={}", info.name)),
        LinkTypeInfo::PerfEvent(info) => Some(format!("{:?}", info.event_type)),
        LinkTypeInfo::Netfilter(info) => Some(format!(
            "family={} hook={} priority={} flags={}",
            info.protocol_family, info.hooknum, info.priority, info.flags
        )),
        LinkTypeInfo::Netkit(info) => Some(format!(
            "ifindex={} attach={:?}",
            info.ifindex, info.attach_type
        )),
        LinkTypeInfo::SockMap(info) => Some(format!(
            "map_id={} attach={:?}",
            info.map_id, info.attach_type
        )),
        LinkTypeInfo::StructOps(info) => Some(format!("map_id={}", info.map_id)),
        LinkTypeInfo::KprobeMulti(info) => Some(format!(
            "count={} flags={} missed={}",
            info.count, info.flags, info.missed
        )),
        LinkTypeInfo::UprobeMulti(info) => Some(format!(
            "count={} flags={} pid={}",
            info.count, info.flags, info.pid
        )),
        LinkTypeInfo::Iter | LinkTypeInfo::Unknown => None,
    }
}

fn link_kind_name(info: &LinkTypeInfo) -> &'static str {
    match info {
        LinkTypeInfo::RawTracepoint(_) => "raw_tracepoint",
        LinkTypeInfo::Tracing(_) => "tracing",
        LinkTypeInfo::Cgroup(_) => "cgroup",
        LinkTypeInfo::Iter => "iter",
        LinkTypeInfo::NetNs(_) => "netns",
        LinkTypeInfo::Xdp(_) => "xdp",
        LinkTypeInfo::StructOps(_) => "struct_ops",
        LinkTypeInfo::Netfilter(_) => "netfilter",
        LinkTypeInfo::KprobeMulti(_) => "kprobe_multi",
        LinkTypeInfo::UprobeMulti(_) => "uprobe_multi",
        LinkTypeInfo::Tcx(_) => "tcx",
        LinkTypeInfo::Netkit(_) => "netkit",
        LinkTypeInfo::SockMap(_) => "sockmap",
        LinkTypeInfo::PerfEvent(_) => "perf_event",
        LinkTypeInfo::Unknown => "unknown",
    }
}

fn non_zero_program_id(id: u32) -> Option<ProgramId> {
    (id != 0).then_some(ProgramId(id))
}

fn non_zero_btf_id(id: u32) -> Option<BtfId> {
    (id != 0).then_some(BtfId(id))
}

fn attachment_from_kind(kind: &str) -> (AttachmentKind, String) {
    if kind.contains("cgroup") {
        (AttachmentKind::Cgroup, "cgroup attachment".into())
    } else if kind.contains("xdp") || kind.contains("net") || kind.contains("tc") {
        (AttachmentKind::Network, "network attachment".into())
    } else if kind.contains("trace") || kind.contains("perf") || kind.contains("probe") {
        (AttachmentKind::Tracing, "tracing attachment".into())
    } else {
        (
            AttachmentKind::Other(kind.to_string()),
            format!("{kind} attachment"),
        )
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn attachment_kinds_are_grouped_for_navigation() {
        let (kind, label) = super::attachment_from_kind("xdp");
        assert_eq!(kind, crate::AttachmentKind::Network);
        assert_eq!(label, "network attachment");
    }

    #[test]
    fn link_kind_names_match_expected_labels() {
        assert_eq!(
            super::link_kind_name(&libbpf_rs::query::LinkTypeInfo::Iter),
            "iter"
        );
    }
}
