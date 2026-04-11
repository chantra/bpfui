//! Snapshot and navigation queries for discovered BPF objects.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Attachment, AttachmentId, Btf, BtfId, BtfOwnerKind, EntityId, Link, LinkId, Map, MapId,
    Program, ProgramId, Result,
};

/// A top-level collection displayed by the UI.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Collection {
    /// Programs collection.
    Programs,
    /// Maps collection.
    Maps,
    /// Links collection.
    Links,
    /// BTF collection.
    Btf,
    /// Attachments collection.
    Attachments,
}

/// A complete, relationship-resolved inventory of BPF objects.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    programs: BTreeMap<ProgramId, Program>,
    maps: BTreeMap<MapId, Map>,
    links: BTreeMap<LinkId, Link>,
    btf: BTreeMap<BtfId, Btf>,
    attachments: BTreeMap<AttachmentId, Attachment>,
}

impl Snapshot {
    /// Loads a fresh snapshot from the current system.
    pub fn load() -> Result<Self> {
        crate::linux::load_snapshot()
    }

    /// Builds a snapshot from already-collected entities, normalizing relationships.
    pub fn from_parts(
        programs: Vec<Program>,
        maps: Vec<Map>,
        links: Vec<Link>,
        btf: Vec<Btf>,
        attachments: Vec<Attachment>,
    ) -> Self {
        let mut snapshot = Self {
            programs: programs.into_iter().map(|item| (item.id, item)).collect(),
            maps: maps.into_iter().map(|item| (item.id, item)).collect(),
            links: links.into_iter().map(|item| (item.id, item)).collect(),
            btf: btf.into_iter().map(|item| (item.id, item)).collect(),
            attachments: attachments
                .into_iter()
                .map(|item| (item.id, item))
                .collect(),
        };
        snapshot.normalize_relationships();
        snapshot
    }

    /// Returns all programs in deterministic order.
    pub fn programs(&self) -> Vec<&Program> {
        self.programs.values().collect()
    }

    /// Returns all maps in deterministic order.
    pub fn maps(&self) -> Vec<&Map> {
        self.maps.values().collect()
    }

    /// Returns all links in deterministic order.
    pub fn links(&self) -> Vec<&Link> {
        self.links.values().collect()
    }

    /// Returns all BTF objects in deterministic order.
    pub fn btf(&self) -> Vec<&Btf> {
        self.btf.values().collect()
    }

    /// Returns all attachment abstractions in deterministic order.
    pub fn attachments(&self) -> Vec<&Attachment> {
        self.attachments.values().collect()
    }

    /// Returns the entities in the requested top-level collection.
    pub fn collection(&self, collection: Collection) -> Vec<EntityId> {
        match collection {
            Collection::Programs => self
                .programs
                .keys()
                .copied()
                .map(EntityId::Program)
                .collect(),
            Collection::Maps => self.maps.keys().copied().map(EntityId::Map).collect(),
            Collection::Links => self.links.keys().copied().map(EntityId::Link).collect(),
            Collection::Btf => self.btf.keys().copied().map(EntityId::Btf).collect(),
            Collection::Attachments => self
                .attachments
                .keys()
                .copied()
                .map(EntityId::Attachment)
                .collect(),
        }
    }

    /// Returns a program by identifier.
    pub fn program(&self, id: ProgramId) -> Option<&Program> {
        self.programs.get(&id)
    }

    /// Returns a map by identifier.
    pub fn map(&self, id: MapId) -> Option<&Map> {
        self.maps.get(&id)
    }

    /// Returns a link by identifier.
    pub fn link(&self, id: LinkId) -> Option<&Link> {
        self.links.get(&id)
    }

    /// Returns a BTF object by identifier.
    pub fn btf_object(&self, id: BtfId) -> Option<&Btf> {
        self.btf.get(&id)
    }

    /// Returns an attachment by identifier.
    pub fn attachment(&self, id: AttachmentId) -> Option<&Attachment> {
        self.attachments.get(&id)
    }

    /// Returns related entities for the given entity.
    pub fn related_entities(&self, id: EntityId) -> Vec<EntityId> {
        match id {
            EntityId::Program(program_id) => self
                .program(program_id)
                .map(|program| {
                    let mut result = Vec::new();
                    result.extend(program.map_ids.iter().copied().map(EntityId::Map));
                    result.extend(program.link_ids.iter().copied().map(EntityId::Link));
                    result.extend(
                        program
                            .attachment_ids
                            .iter()
                            .copied()
                            .map(EntityId::Attachment),
                    );
                    if let Some(btf_id) = program.btf_id {
                        result.push(EntityId::Btf(btf_id));
                    }
                    result
                })
                .unwrap_or_default(),
            EntityId::Map(map_id) => self
                .map(map_id)
                .map(|map| {
                    let mut result: Vec<_> = map
                        .program_ids
                        .iter()
                        .copied()
                        .map(EntityId::Program)
                        .collect();
                    if let Some(btf_id) = map.btf_id {
                        result.push(EntityId::Btf(btf_id));
                    }
                    result
                })
                .unwrap_or_default(),
            EntityId::Link(link_id) => self
                .link(link_id)
                .map(|link| {
                    let mut result = Vec::new();
                    if let Some(program_id) = link.program_id {
                        result.push(EntityId::Program(program_id));
                    }
                    if let Some(attachment_id) = link.attachment_id {
                        result.push(EntityId::Attachment(attachment_id));
                    }
                    result
                })
                .unwrap_or_default(),
            EntityId::Btf(btf_id) => self
                .btf_object(btf_id)
                .map(|btf| {
                    let mut result = Vec::new();
                    result.extend(btf.program_ids.iter().copied().map(EntityId::Program));
                    result.extend(btf.map_ids.iter().copied().map(EntityId::Map));
                    result
                })
                .unwrap_or_default(),
            EntityId::Attachment(attachment_id) => self
                .attachment(attachment_id)
                .map(|attachment| {
                    let mut result = Vec::new();
                    if let Some(program_id) = attachment.program_id {
                        result.push(EntityId::Program(program_id));
                    }
                    if let Some(link_id) = attachment.link_id {
                        result.push(EntityId::Link(link_id));
                    }
                    result
                })
                .unwrap_or_default(),
        }
    }

    fn normalize_relationships(&mut self) {
        for program in self.programs.values_mut() {
            dedup_vec(&mut program.map_ids);
            dedup_vec(&mut program.link_ids);
            dedup_vec(&mut program.attachment_ids);
        }

        for map in self.maps.values_mut() {
            dedup_vec(&mut map.program_ids);
        }

        for btf in self.btf.values_mut() {
            dedup_vec(&mut btf.program_ids);
            dedup_vec(&mut btf.map_ids);
        }

        let program_to_maps: Vec<_> = self
            .programs
            .values()
            .flat_map(|program| {
                program
                    .map_ids
                    .iter()
                    .map(move |map_id| (*map_id, program.id))
            })
            .collect();

        for (map_id, program_id) in program_to_maps {
            if let Some(map) = self.maps.get_mut(&map_id) {
                map.program_ids.push(program_id);
                dedup_vec(&mut map.program_ids);
            }
        }

        let program_to_btf: Vec<_> = self
            .programs
            .values()
            .filter_map(|program| program.btf_id.map(|btf_id| (btf_id, program.id)))
            .collect();

        for (btf_id, program_id) in program_to_btf {
            if let Some(item) = self.btf.get_mut(&btf_id) {
                item.program_ids.push(program_id);
                dedup_vec(&mut item.program_ids);
            }
        }

        let map_to_btf: Vec<_> = self
            .maps
            .values()
            .filter_map(|map| map.btf_id.map(|btf_id| (btf_id, map.id)))
            .collect();

        for (btf_id, map_id) in map_to_btf {
            if let Some(item) = self.btf.get_mut(&btf_id) {
                item.map_ids.push(map_id);
                dedup_vec(&mut item.map_ids);
            }
        }

        let btf_updates: Vec<_> = self
            .btf
            .values()
            .map(|btf| {
                (
                    btf.id,
                    classify_btf_owner(btf),
                    describe_btf_owner(btf, &self.programs, &self.maps),
                )
            })
            .collect();

        for (btf_id, owner_kind, owner_label) in btf_updates {
            if let Some(btf) = self.btf.get_mut(&btf_id) {
                btf.owner_kind = owner_kind;
                btf.owner_label = owner_label;
            }
        }

        let attachment_refs: Vec<_> = self
            .attachments
            .values()
            .filter_map(|attachment| {
                attachment
                    .program_id
                    .map(|program_id| (attachment.id, program_id))
            })
            .collect();

        for (attachment_id, program_id) in attachment_refs {
            if let Some(program) = self.programs.get_mut(&program_id) {
                program.attachment_ids.push(attachment_id);
                dedup_vec(&mut program.attachment_ids);
            }
        }

        let link_refs: Vec<_> = self
            .links
            .values()
            .filter_map(|link| link.program_id.map(|program_id| (link.id, program_id)))
            .collect();

        for (link_id, program_id) in link_refs {
            if let Some(program) = self.programs.get_mut(&program_id) {
                program.link_ids.push(link_id);
                dedup_vec(&mut program.link_ids);
            }
        }
    }
}

fn dedup_vec<T>(items: &mut Vec<T>)
where
    T: Copy + Ord,
{
    let mut set = BTreeSet::new();
    items.retain(|item| set.insert(*item));
}

fn classify_btf_owner(btf: &Btf) -> BtfOwnerKind {
    if btf.is_kernel {
        BtfOwnerKind::Kernel
    } else if !btf.program_ids.is_empty() && !btf.map_ids.is_empty() {
        BtfOwnerKind::Mixed
    } else if !btf.program_ids.is_empty() {
        BtfOwnerKind::Program
    } else if !btf.map_ids.is_empty() {
        BtfOwnerKind::Map
    } else {
        BtfOwnerKind::Unreferenced
    }
}

fn describe_btf_owner(
    btf: &Btf,
    programs: &BTreeMap<ProgramId, Program>,
    maps: &BTreeMap<MapId, Map>,
) -> Option<String> {
    match classify_btf_owner(btf) {
        BtfOwnerKind::Kernel => Some("vmlinux".into()),
        BtfOwnerKind::Program if btf.program_ids.len() == 1 => btf
            .program_ids
            .first()
            .and_then(|id| programs.get(id))
            .map(|program| format!("{} [prog]", program.name)),
        BtfOwnerKind::Program => Some(format!("{} programs", btf.program_ids.len())),
        BtfOwnerKind::Map if btf.map_ids.len() == 1 => btf
            .map_ids
            .first()
            .and_then(|id| maps.get(id))
            .map(|map| format!("{} [map]", map.name)),
        BtfOwnerKind::Map => Some(format!("{} maps", btf.map_ids.len())),
        BtfOwnerKind::Mixed => Some(format!(
            "{} programs, {} maps",
            btf.program_ids.len(),
            btf.map_ids.len()
        )),
        BtfOwnerKind::Unreferenced => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Attachment, AttachmentId, AttachmentKind, BpfType, Btf, BtfId, BtfOwnerKind, EntityId,
        Link, LinkId, Map, MapId, Program, ProgramId,
    };

    use super::{Collection, Snapshot};

    #[test]
    fn snapshot_normalizes_relationships() {
        let snapshot = Snapshot::from_parts(
            vec![Program {
                id: ProgramId(10),
                name: "xdp_ingress".into(),
                kind: BpfType("xdp".into()),
                attach_type: Some("xdp".into()),
                tag: Some("abcd".into()),
                owner_uid: Some(0),
                btf_id: Some(BtfId(7)),
                pin_path: None,
                runtime_stats: None,
                map_ids: vec![MapId(1), MapId(1)],
                link_ids: vec![],
                attachment_ids: vec![],
            }],
            vec![Map {
                id: MapId(1),
                name: "stats".into(),
                kind: BpfType("array".into()),
                key_size: 4,
                value_size: 8,
                max_entries: 16,
                flags: 0,
                btf_id: Some(BtfId(7)),
                btf_key_type_id: None,
                btf_value_type_id: None,
                pin_path: None,
                program_ids: vec![],
            }],
            vec![Link {
                id: LinkId(22),
                kind: BpfType("xdp".into()),
                program_id: Some(ProgramId(10)),
                target: Some("ifindex=2".into()),
                attachment_id: Some(AttachmentId(31)),
                pin_path: None,
            }],
            vec![Btf {
                id: BtfId(7),
                name: Some("vmlinux".into()),
                size: Some(4096),
                is_kernel: true,
                owner_kind: BtfOwnerKind::Kernel,
                owner_label: Some("vmlinux".into()),
                summary: None,
                parsed_types: None,
                program_ids: vec![],
                map_ids: vec![],
            }],
            vec![Attachment {
                id: AttachmentId(31),
                kind: AttachmentKind::Network,
                name: "eth0 ingress".into(),
                target: Some("ifindex=2".into()),
                program_id: Some(ProgramId(10)),
                link_id: Some(LinkId(22)),
            }],
        );

        let program = snapshot.program(ProgramId(10)).unwrap();
        assert_eq!(program.map_ids, vec![MapId(1)]);
        assert_eq!(program.link_ids, vec![LinkId(22)]);
        assert_eq!(program.attachment_ids, vec![AttachmentId(31)]);

        let map = snapshot.map(MapId(1)).unwrap();
        assert_eq!(map.program_ids, vec![ProgramId(10)]);

        let btf = snapshot.btf_object(BtfId(7)).unwrap();
        assert_eq!(btf.program_ids, vec![ProgramId(10)]);
        assert_eq!(btf.map_ids, vec![MapId(1)]);
        assert_eq!(btf.owner_kind, BtfOwnerKind::Kernel);
        assert_eq!(btf.owner_label.as_deref(), Some("vmlinux"));
    }

    #[test]
    fn snapshot_returns_empty_collections() {
        let snapshot = Snapshot::default();

        assert!(snapshot.collection(Collection::Programs).is_empty());
        assert!(snapshot
            .related_entities(EntityId::Program(ProgramId(1)))
            .is_empty());
        assert!(snapshot.programs().is_empty());
        assert!(snapshot.maps().is_empty());
    }

    #[test]
    fn snapshot_derives_owner_labels_for_anonymous_btf() {
        let snapshot = Snapshot::from_parts(
            vec![Program {
                id: ProgramId(1),
                name: "xdp_demo".into(),
                kind: BpfType("xdp".into()),
                attach_type: None,
                tag: None,
                owner_uid: None,
                btf_id: Some(BtfId(20)),
                pin_path: None,
                runtime_stats: None,
                map_ids: vec![],
                link_ids: vec![],
                attachment_ids: vec![],
            }],
            vec![],
            vec![],
            vec![Btf {
                id: BtfId(20),
                name: None,
                size: Some(128),
                is_kernel: false,
                owner_kind: BtfOwnerKind::Unreferenced,
                owner_label: None,
                summary: None,
                parsed_types: None,
                program_ids: vec![],
                map_ids: vec![],
            }],
            vec![],
        );

        let btf = snapshot.btf_object(BtfId(20)).unwrap();
        assert_eq!(btf.owner_kind, BtfOwnerKind::Program);
        assert_eq!(btf.owner_label.as_deref(), Some("xdp_demo [prog]"));
    }

    #[test]
    fn related_entities_follow_navigation_edges() {
        let snapshot = Snapshot::from_parts(
            vec![Program {
                id: ProgramId(3),
                name: "cgroup_skb".into(),
                kind: BpfType("cgroup_skb".into()),
                attach_type: Some("ingress".into()),
                tag: None,
                owner_uid: None,
                btf_id: None,
                pin_path: None,
                runtime_stats: None,
                map_ids: vec![MapId(8)],
                link_ids: vec![LinkId(9)],
                attachment_ids: vec![AttachmentId(11)],
            }],
            vec![Map {
                id: MapId(8),
                name: "policy".into(),
                kind: BpfType("hash".into()),
                key_size: 16,
                value_size: 8,
                max_entries: 1024,
                flags: 0,
                btf_id: None,
                btf_key_type_id: None,
                btf_value_type_id: None,
                pin_path: None,
                program_ids: vec![],
            }],
            vec![Link {
                id: LinkId(9),
                kind: BpfType("cgroup".into()),
                program_id: Some(ProgramId(3)),
                target: Some("/sys/fs/cgroup/demo".into()),
                attachment_id: Some(AttachmentId(11)),
                pin_path: None,
            }],
            vec![],
            vec![Attachment {
                id: AttachmentId(11),
                kind: AttachmentKind::Cgroup,
                name: "demo ingress".into(),
                target: Some("/sys/fs/cgroup/demo".into()),
                program_id: Some(ProgramId(3)),
                link_id: Some(LinkId(9)),
            }],
        );

        assert_eq!(
            snapshot.related_entities(EntityId::Program(ProgramId(3))),
            vec![
                EntityId::Map(MapId(8)),
                EntityId::Link(LinkId(9)),
                EntityId::Attachment(AttachmentId(11))
            ]
        );
        assert_eq!(
            snapshot.related_entities(EntityId::Attachment(AttachmentId(11))),
            vec![EntityId::Program(ProgramId(3)), EntityId::Link(LinkId(9))]
        );
    }
}
