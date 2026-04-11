//! Linux-specific inventory collection built on top of `libbpf-rs`.

use std::{collections::BTreeMap, fs, os::fd::AsFd, path::Path};

use libbpf_rs::{
    query::{
        BtfInfoIter, LinkInfoIter, LinkTypeInfo, MapInfoIter, ProgInfoIter, ProgInfoQueryOptions,
    },
    MapCore, MapHandle,
};

use crate::{
    parse_btf_summary, parse_btf_types, Attachment, AttachmentId, AttachmentKind, BpfType, Btf,
    BtfId, BtfOwnerKind, Link, LinkId, Map, MapId, Program, ProgramId, ProgramRuntimeStats,
    Snapshot,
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
    let pin_paths = collect_pin_paths();

    let programs = apply_program_pin_paths(programs, &pin_paths.programs);
    let maps = apply_map_pin_paths(maps, &pin_paths.maps);
    let links = apply_link_pin_paths(links, &pin_paths.links);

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
        pin_path: None,
        runtime_stats: Some(ProgramRuntimeStats {
            run_time_ns: info.run_time_ns,
            run_cnt: info.run_cnt,
            recursion_misses: info.recursion_misses,
        }),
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
        btf_key_type_id: non_zero_u32(info.btf_key_type_id),
        btf_value_type_id: non_zero_u32(info.btf_value_type_id),
        pin_path: None,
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
        pin_path: None,
    }
}

fn btf_from_info(info: libbpf_rs::query::BtfInfo) -> Btf {
    let name = info
        .name
        .to_string_lossy()
        .trim_end_matches('\0')
        .to_owned();
    let parsed_types = parse_btf_types(&info.btf).ok();
    let summary = parsed_types
        .as_ref()
        .and_then(|types| crate::summarize_types(types).ok())
        .or_else(|| parse_btf_summary(&info.btf).ok());

    Btf {
        id: BtfId(info.id),
        name: (!name.is_empty()).then_some(name.clone()),
        size: Some(info.btf.len() as u32),
        is_kernel: name == "vmlinux",
        owner_kind: if name == "vmlinux" {
            BtfOwnerKind::Kernel
        } else {
            BtfOwnerKind::Unreferenced
        },
        owner_label: None,
        summary,
        parsed_types,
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

fn non_zero_u32(value: u32) -> Option<u32> {
    (value != 0).then_some(value)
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

#[derive(Default)]
struct PinPaths {
    programs: BTreeMap<ProgramId, String>,
    maps: BTreeMap<MapId, String>,
    links: BTreeMap<LinkId, String>,
}

fn collect_pin_paths() -> PinPaths {
    let mut pin_paths = PinPaths::default();
    scan_bpffs(Path::new("/sys/fs/bpf"), &mut pin_paths);
    pin_paths
}

fn scan_bpffs(root: &Path, pin_paths: &mut PinPaths) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };

        if file_type.is_dir() {
            scan_bpffs(&path, pin_paths);
        } else {
            inspect_pinned_object(&path, pin_paths);
        }
    }
}

fn inspect_pinned_object(path: &Path, pin_paths: &mut PinPaths) {
    let Some(path_string) = path.as_os_str().to_str().map(ToOwned::to_owned) else {
        return;
    };

    if let Ok(handle) = MapHandle::from_pinned_path(path) {
        if let Ok(info) = MapCore::info(&handle) {
            pin_paths
                .maps
                .entry(MapId(info.info.id))
                .or_insert(path_string);
        }
        return;
    }

    if let Ok(fd) = libbpf_rs::Program::fd_from_pinned_path(path) {
        if let Ok(id) = libbpf_rs::Program::id_from_fd(fd.as_fd()) {
            pin_paths
                .programs
                .entry(ProgramId(id))
                .or_insert(path_string);
        }
        return;
    }

    if let Ok(link) = libbpf_rs::Link::open(path) {
        if let Ok(info) = link.info() {
            pin_paths
                .links
                .entry(LinkId(info.id))
                .or_insert(path_string);
        }
    }
}

fn apply_program_pin_paths(
    programs: Vec<Program>,
    pin_paths: &BTreeMap<ProgramId, String>,
) -> Vec<Program> {
    programs
        .into_iter()
        .map(|mut program| {
            program.pin_path = pin_paths.get(&program.id).cloned();
            program
        })
        .collect()
}

fn apply_map_pin_paths(maps: Vec<Map>, pin_paths: &BTreeMap<MapId, String>) -> Vec<Map> {
    maps.into_iter()
        .map(|mut map| {
            map.pin_path = pin_paths.get(&map.id).cloned();
            map
        })
        .collect()
}

fn apply_link_pin_paths(links: Vec<Link>, pin_paths: &BTreeMap<LinkId, String>) -> Vec<Link> {
    links
        .into_iter()
        .map(|mut link| {
            link.pin_path = pin_paths.get(&link.id).cloned();
            link
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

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

    #[test]
    fn applies_pin_paths_to_maps() {
        let maps = vec![crate::Map {
            id: crate::MapId(7),
            name: "stats".into(),
            kind: crate::BpfType("hash".into()),
            key_size: 4,
            value_size: 8,
            max_entries: 16,
            flags: 0,
            btf_id: None,
            btf_key_type_id: None,
            btf_value_type_id: None,
            pin_path: None,
            program_ids: vec![],
        }];
        let pin_paths = BTreeMap::from([(crate::MapId(7), "/sys/fs/bpf/stats".to_string())]);

        let maps = super::apply_map_pin_paths(maps, &pin_paths);

        assert_eq!(maps[0].pin_path.as_deref(), Some("/sys/fs/bpf/stats"));
    }
}
