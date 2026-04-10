//! Runtime statistics helpers for BPF programs.

use std::{
    collections::BTreeMap,
    io,
    os::fd::{FromRawFd, OwnedFd},
    time::Duration,
};

use crate::{Error, ProgramId, Result, Snapshot};

/// Cumulative runtime counters reported by the kernel for a program.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProgramRuntimeStats {
    /// Total accumulated runtime in nanoseconds.
    pub run_time_ns: u64,
    /// Total number of program invocations.
    pub run_cnt: u64,
    /// Total skipped executions due to recursion prevention.
    pub recursion_misses: u64,
}

/// Per-interval metrics derived from cumulative runtime counters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ProgramMetrics {
    /// Average runtime per invocation in nanoseconds.
    pub average_runtime_ns: Option<u64>,
    /// Invocations per second during the sampling window.
    pub events_per_sec: f64,
    /// Runtime consumed during the sampling window as a percentage of one CPU.
    pub cpu_pct: f64,
    /// Delta in runtime for the sampling window.
    pub run_time_ns_delta: u64,
    /// Delta in invocations for the sampling window.
    pub run_cnt_delta: u64,
    /// Delta in recursion misses for the sampling window.
    pub recursion_misses_delta: u64,
}

/// RAII handle that keeps kernel runtime accounting enabled while it is alive.
#[derive(Debug)]
pub struct RuntimeStatsGuard {
    fd: OwnedFd,
}

impl RuntimeStatsGuard {
    /// Enables kernel runtime accounting for BPF programs.
    pub fn enable() -> Result<Self> {
        Self::enable_with(|stats_type| {
            // SAFETY: `bpf_enable_stats` does not retain the provided scalar value.
            unsafe { libbpf_sys::bpf_enable_stats(stats_type) }
        })
    }

    fn enable_with<F>(enable: F) -> Result<Self>
    where
        F: FnOnce(libbpf_sys::bpf_stats_type) -> i32,
    {
        let fd = enable(libbpf_sys::BPF_STATS_RUN_TIME);
        if fd < 0 {
            return Err(Error::Query(format!(
                "failed to enable BPF runtime stats: {}",
                io::Error::last_os_error()
            )));
        }

        // SAFETY: `bpf_enable_stats` returns an owned file descriptor on success.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self { fd })
    }

    /// Builds a guard from an already-owned file descriptor.
    ///
    /// This is primarily intended for tests and advanced callers that already
    /// manage the lifetime of a `BPF_ENABLE_STATS` descriptor.
    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        Self { fd }
    }

    /// Returns the raw file descriptor used to keep runtime accounting enabled.
    pub fn as_raw_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;

        self.fd.as_raw_fd()
    }
}

/// Extracts cumulative runtime stats for every program that currently exposes them.
pub fn snapshot_program_runtime_stats(
    snapshot: &Snapshot,
) -> BTreeMap<ProgramId, ProgramRuntimeStats> {
    snapshot
        .programs()
        .into_iter()
        .filter_map(|program| program.runtime_stats.map(|stats| (program.id, stats)))
        .collect()
}

/// Derives per-interval program metrics from two cumulative samples.
pub fn derive_program_metrics(
    previous: &BTreeMap<ProgramId, ProgramRuntimeStats>,
    current: &BTreeMap<ProgramId, ProgramRuntimeStats>,
    elapsed: Duration,
) -> BTreeMap<ProgramId, ProgramMetrics> {
    let elapsed_ns = elapsed.as_nanos();
    if elapsed_ns == 0 {
        return BTreeMap::new();
    }

    current
        .iter()
        .filter_map(|(program_id, current_stats)| {
            let previous_stats = previous.get(program_id)?;
            let run_time_ns_delta = current_stats
                .run_time_ns
                .saturating_sub(previous_stats.run_time_ns);
            let run_cnt_delta = current_stats.run_cnt.saturating_sub(previous_stats.run_cnt);
            let recursion_misses_delta = current_stats
                .recursion_misses
                .saturating_sub(previous_stats.recursion_misses);
            let events_per_sec = (run_cnt_delta as f64) / elapsed.as_secs_f64();
            let cpu_pct = ((run_time_ns_delta as f64) / (elapsed_ns as f64)) * 100.0;
            let average_runtime_ns = if run_cnt_delta == 0 {
                None
            } else {
                Some(run_time_ns_delta / run_cnt_delta)
            };

            Some((
                *program_id,
                ProgramMetrics {
                    average_runtime_ns,
                    events_per_sec,
                    cpu_pct,
                    run_time_ns_delta,
                    run_cnt_delta,
                    recursion_misses_delta,
                },
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        time::Duration,
    };

    use crate::{
        derive_program_metrics, snapshot_program_runtime_stats, BpfType, Program, ProgramId,
        RuntimeStatsGuard, Snapshot,
    };

    use super::ProgramRuntimeStats;

    #[test]
    fn derives_interval_metrics_from_cumulative_stats() {
        let previous = BTreeMap::from([(
            ProgramId(7),
            ProgramRuntimeStats {
                run_time_ns: 1_000,
                run_cnt: 10,
                recursion_misses: 2,
            },
        )]);
        let current = BTreeMap::from([(
            ProgramId(7),
            ProgramRuntimeStats {
                run_time_ns: 5_000,
                run_cnt: 18,
                recursion_misses: 3,
            },
        )]);

        let metrics = derive_program_metrics(&previous, &current, Duration::from_secs(2));
        let program = metrics.get(&ProgramId(7)).unwrap();

        assert_eq!(program.average_runtime_ns, Some(500));
        assert_eq!(program.run_time_ns_delta, 4_000);
        assert_eq!(program.run_cnt_delta, 8);
        assert_eq!(program.recursion_misses_delta, 1);
        assert_eq!(program.events_per_sec, 4.0);
        assert!((program.cpu_pct - 0.0002).abs() < f64::EPSILON);
    }

    #[test]
    fn returns_empty_metrics_for_zero_elapsed() {
        let metrics = derive_program_metrics(&BTreeMap::new(), &BTreeMap::new(), Duration::ZERO);
        assert!(metrics.is_empty());
    }

    #[test]
    fn handles_zero_run_delta_without_dividing() {
        let previous = BTreeMap::from([(
            ProgramId(7),
            ProgramRuntimeStats {
                run_time_ns: 1_000,
                run_cnt: 10,
                recursion_misses: 2,
            },
        )]);
        let current = BTreeMap::from([(
            ProgramId(7),
            ProgramRuntimeStats {
                run_time_ns: 2_000,
                run_cnt: 10,
                recursion_misses: 2,
            },
        )]);

        let metrics = derive_program_metrics(&previous, &current, Duration::from_secs(1));
        assert_eq!(metrics.get(&ProgramId(7)).unwrap().average_runtime_ns, None);
    }

    #[test]
    fn ignores_programs_without_a_previous_sample() {
        let current = BTreeMap::from([(
            ProgramId(7),
            ProgramRuntimeStats {
                run_time_ns: 2_000,
                run_cnt: 10,
                recursion_misses: 2,
            },
        )]);

        let metrics = derive_program_metrics(&BTreeMap::new(), &current, Duration::from_secs(1));
        assert!(metrics.is_empty());
    }

    #[test]
    fn extracts_runtime_stats_from_snapshots() {
        let snapshot = Snapshot::from_parts(
            vec![Program {
                id: ProgramId(9),
                name: "xdp".into(),
                kind: BpfType("xdp".into()),
                attach_type: None,
                tag: None,
                owner_uid: None,
                btf_id: None,
                pin_path: None,
                runtime_stats: Some(ProgramRuntimeStats {
                    run_time_ns: 42,
                    run_cnt: 7,
                    recursion_misses: 1,
                }),
                map_ids: vec![],
                link_ids: vec![],
                attachment_ids: vec![],
            }],
            vec![],
            vec![],
            vec![],
            vec![],
        );

        assert_eq!(
            snapshot_program_runtime_stats(&snapshot).get(&ProgramId(9)),
            Some(&ProgramRuntimeStats {
                run_time_ns: 42,
                run_cnt: 7,
                recursion_misses: 1,
            })
        );
    }

    #[test]
    fn enable_runtime_stats_maps_kernel_errors() {
        let error = RuntimeStatsGuard::enable_with(|_| -1).unwrap_err();
        assert!(error
            .to_string()
            .contains("failed to enable BPF runtime stats"));
    }

    #[test]
    fn runtime_stats_guard_closes_its_file_descriptor_on_drop() {
        let original_fd = unsafe { libc::dup(libc::STDERR_FILENO) };
        assert!(original_fd >= 0);
        // SAFETY: `dup` returns a new owned file descriptor on success.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(original_fd) };
        let raw_fd = owned_fd.as_raw_fd();
        let guard = RuntimeStatsGuard::from_owned_fd(owned_fd);

        assert_eq!(guard.as_raw_fd(), raw_fd);
        drop(guard);

        // SAFETY: `fcntl` does not retain the fd and is used only to verify closure.
        let result = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
        assert_eq!(result, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
    }
}
