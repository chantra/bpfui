//! Read-only map entry loading for navigable BPF maps.

use crate::{BpfType, MapId, Result};

/// A single key/value entry loaded from a map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MapEntry {
    /// The raw map key bytes.
    pub key: Vec<u8>,
    /// The raw map value bytes.
    pub value: MapEntryValue,
}

/// The raw value payload for a loaded map entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MapEntryValue {
    /// A regular non-per-cpu value.
    Bytes(Vec<u8>),
    /// One value per CPU for per-cpu maps.
    PerCpu(Vec<Vec<u8>>),
}

/// A best-effort snapshot of loaded entries for a map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MapEntries {
    /// The map identifier used to load these entries.
    pub map_id: MapId,
    /// The map type label.
    pub map_type: BpfType,
    /// The map key size in bytes.
    pub key_size: u32,
    /// The map value size in bytes.
    pub value_size: u32,
    /// The loaded entries.
    pub entries: Vec<MapEntry>,
    /// Whether loading stopped because the caller-provided limit was reached.
    pub truncated: bool,
}

impl MapEntries {
    /// Loads up to `limit` entries for the given map identifier.
    pub fn load(map_id: MapId, limit: usize) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            imp::load_map_entries(map_id, limit)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (map_id, limit);
            Err(Error::UnsupportedPlatform)
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use libbpf_rs::{MapCore, MapFlags, MapHandle, MapType};

    use super::{MapEntries, MapEntry, MapEntryValue};
    use crate::{BpfType, Error, MapId, Result};

    trait MapDataSource {
        fn map_type(&self) -> MapType;
        fn keys(&self, limit: usize) -> Result<Vec<Vec<u8>>>;
        fn lookup(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
        fn lookup_percpu(&self, key: &[u8]) -> Result<Option<Vec<Vec<u8>>>>;
    }

    impl MapDataSource for MapHandle {
        fn map_type(&self) -> MapType {
            MapCore::map_type(self)
        }

        fn keys(&self, limit: usize) -> Result<Vec<Vec<u8>>> {
            Ok(MapCore::keys(self).take(limit).collect())
        }

        fn lookup(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            MapCore::lookup(self, key, MapFlags::empty()).map_err(map_error)
        }

        fn lookup_percpu(&self, key: &[u8]) -> Result<Option<Vec<Vec<u8>>>> {
            MapCore::lookup_percpu(self, key, MapFlags::empty()).map_err(map_error)
        }
    }

    pub fn load_map_entries(map_id: MapId, limit: usize) -> Result<MapEntries> {
        let handle = MapHandle::from_map_id(map_id.0).map_err(map_error)?;
        let map_type = MapCore::map_type(&handle);
        let key_size = MapCore::key_size(&handle);
        let value_size = MapCore::value_size(&handle);
        let type_name = BpfType(format!("{map_type:?}").to_ascii_lowercase());
        collect_entries(map_id, &handle, type_name, key_size, value_size, limit)
    }

    fn collect_entries<S: MapDataSource>(
        map_id: MapId,
        source: &S,
        map_type: BpfType,
        key_size: u32,
        value_size: u32,
        limit: usize,
    ) -> Result<MapEntries> {
        if limit == 0 {
            return Ok(MapEntries {
                map_id,
                map_type,
                key_size,
                value_size,
                entries: Vec::new(),
                truncated: false,
            });
        }

        match source.map_type() {
            MapType::Queue | MapType::Stack | MapType::BloomFilter => {
                return Err(Error::Query(format!(
                    "map content viewing is not yet supported for {:?} maps",
                    source.map_type()
                )))
            }
            _ => {}
        }

        let mut entries = Vec::new();
        let mut truncated = false;
        let keys = source.keys(limit + 1)?;

        for (index, key) in keys.into_iter().enumerate() {
            if index >= limit {
                truncated = true;
                break;
            }

            let value = if source.map_type().is_percpu() {
                match source.lookup_percpu(&key)? {
                    Some(value) => MapEntryValue::PerCpu(value),
                    None => continue,
                }
            } else {
                match source.lookup(&key)? {
                    Some(value) => MapEntryValue::Bytes(value),
                    None => continue,
                }
            };

            entries.push(MapEntry { key, value });
        }

        Ok(MapEntries {
            map_id,
            map_type,
            key_size,
            value_size,
            entries,
            truncated,
        })
    }

    fn map_error(error: libbpf_rs::Error) -> Error {
        Error::Query(error.to_string())
    }

    #[cfg(test)]
    mod tests {
        use libbpf_rs::MapType;

        use super::{collect_entries, MapDataSource};
        use crate::{BpfType, Error, MapEntryValue, MapId};

        struct FakeMapSource {
            map_type: MapType,
            keys: Vec<Vec<u8>>,
            values: Vec<Vec<u8>>,
            percpu_values: Vec<Vec<Vec<u8>>>,
        }

        impl MapDataSource for FakeMapSource {
            fn map_type(&self) -> MapType {
                self.map_type
            }

            fn keys(&self, limit: usize) -> crate::Result<Vec<Vec<u8>>> {
                Ok(self.keys.iter().take(limit).cloned().collect())
            }

            fn lookup(&self, key: &[u8]) -> crate::Result<Option<Vec<u8>>> {
                Ok(self
                    .keys
                    .iter()
                    .position(|candidate| candidate.as_slice() == key)
                    .and_then(|index| self.values.get(index).cloned()))
            }

            fn lookup_percpu(&self, key: &[u8]) -> crate::Result<Option<Vec<Vec<u8>>>> {
                Ok(self
                    .keys
                    .iter()
                    .position(|candidate| candidate.as_slice() == key)
                    .and_then(|index| self.percpu_values.get(index).cloned()))
            }
        }

        #[test]
        fn collects_regular_map_entries() {
            let source = FakeMapSource {
                map_type: MapType::Hash,
                keys: vec![vec![1, 0, 0, 0]],
                values: vec![vec![42, 0, 0, 0]],
                percpu_values: vec![],
            };

            let entries =
                collect_entries(MapId(1), &source, BpfType("hash".into()), 4, 4, 10).unwrap();

            assert_eq!(entries.entries.len(), 1);
            assert_eq!(
                entries.entries[0].value,
                MapEntryValue::Bytes(vec![42, 0, 0, 0])
            );
            assert!(!entries.truncated);
        }

        #[test]
        fn collects_percpu_map_entries() {
            let source = FakeMapSource {
                map_type: MapType::PercpuHash,
                keys: vec![vec![1, 0, 0, 0]],
                values: vec![],
                percpu_values: vec![vec![vec![1, 0, 0, 0], vec![2, 0, 0, 0]]],
            };

            let entries =
                collect_entries(MapId(2), &source, BpfType("percpu_hash".into()), 4, 4, 10)
                    .unwrap();

            assert_eq!(
                entries.entries[0].value,
                MapEntryValue::PerCpu(vec![vec![1, 0, 0, 0], vec![2, 0, 0, 0]])
            );
        }

        #[test]
        fn reports_truncation_when_limit_is_hit() {
            let source = FakeMapSource {
                map_type: MapType::Hash,
                keys: vec![vec![1], vec![2]],
                values: vec![vec![10], vec![20]],
                percpu_values: vec![],
            };

            let entries =
                collect_entries(MapId(3), &source, BpfType("hash".into()), 1, 1, 1).unwrap();

            assert_eq!(entries.entries.len(), 1);
            assert!(entries.truncated);
        }

        #[test]
        fn rejects_keyless_maps_for_now() {
            let source = FakeMapSource {
                map_type: MapType::Queue,
                keys: vec![],
                values: vec![],
                percpu_values: vec![],
            };

            let error =
                collect_entries(MapId(4), &source, BpfType("queue".into()), 0, 8, 16).unwrap_err();

            assert!(matches!(error, Error::Query(_)));
        }
    }
}
