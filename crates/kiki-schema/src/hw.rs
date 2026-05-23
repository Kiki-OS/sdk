//! Hardware capability detection + requirements gating.
//!
//! [`HwProfile`] is a snapshot of the local machine's resources, typically
//! gathered at boot by `agentd` and refreshed on hardware change events. Model
//! manifests are checked against this profile by [`ModelRequirements::satisfied_by`]
//! before install is allowed.
//!
//! Detection is best-effort and platform-aware. On non-Linux hosts (developer
//! workstations) [`HwProfile::detect_local`] returns conservative defaults
//! sufficient to run dev-mode checks; production installs MUST be gated by
//! `agentd`'s `agentd-hw` probe instead.

use crate::manifest::{ModelArch, ModelRequirements};

#[derive(Debug, Clone)]
pub struct HwProfile {
    pub ram_bytes:        u64,
    pub disk_free_bytes:  u64,
    pub vram_bytes:       u64,
    pub arch:             ModelArch,
    pub has_gpu:          bool,
}

#[derive(Debug, thiserror::Error)]
pub enum RequirementsUnmet {
    #[error("requires {required} bytes of RAM; host has {available}")]
    Ram { required: u64, available: u64 },
    #[error("requires {required} bytes of disk; host has {available} free")]
    Disk { required: u64, available: u64 },
    #[error("requires GPU but host has none")]
    GpuMissing,
    #[error("requires {required} bytes of VRAM; host GPU has {available}")]
    Vram { required: u64, available: u64 },
    #[error("requires arch in {required:?}; host is {actual:?}")]
    Arch { required: Vec<ModelArch>, actual: ModelArch },
}

impl ModelRequirements {
    /// Returns Ok iff every floor is satisfied. Returns the FIRST violation,
    /// not all of them — callers re-run after fixing each.
    pub fn satisfied_by(&self, hw: &HwProfile) -> Result<(), RequirementsUnmet> {
        if hw.ram_bytes < self.ram_bytes {
            return Err(RequirementsUnmet::Ram {
                required: self.ram_bytes,
                available: hw.ram_bytes,
            });
        }
        if hw.disk_free_bytes < self.disk_bytes {
            return Err(RequirementsUnmet::Disk {
                required: self.disk_bytes,
                available: hw.disk_free_bytes,
            });
        }
        if self.gpu_required && !hw.has_gpu {
            return Err(RequirementsUnmet::GpuMissing);
        }
        if self.vram_bytes > 0 && hw.vram_bytes < self.vram_bytes {
            return Err(RequirementsUnmet::Vram {
                required: self.vram_bytes,
                available: hw.vram_bytes,
            });
        }
        if !self.arch.is_empty() && !self.arch.contains(&hw.arch) {
            return Err(RequirementsUnmet::Arch {
                required: self.arch.clone(),
                actual: hw.arch,
            });
        }
        Ok(())
    }
}

impl HwProfile {
    /// Best-effort local detection. See module docs for platform caveats.
    pub fn detect_local() -> Self {
        Self {
            ram_bytes:       detect_ram().unwrap_or(0),
            disk_free_bytes: 0,
            vram_bytes:      0,
            arch:            detect_arch(),
            has_gpu:         false,
        }
    }
}

fn detect_arch() -> ModelArch {
    if cfg!(target_arch = "x86_64") {
        ModelArch::X86_64
    } else if cfg!(target_arch = "aarch64") {
        ModelArch::Aarch64
    } else if cfg!(target_arch = "riscv64") {
        ModelArch::Riscv64
    } else {
        ModelArch::X86_64
    }
}

#[cfg(target_os = "linux")]
fn detect_ram() -> Option<u64> {
    use std::fs::read_to_string;
    let s = read_to_string("/proc/meminfo").ok()?;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kib: u64 = rest
                .split_whitespace()
                .next()?
                .parse()
                .ok()?;
            return Some(kib.saturating_mul(1024));
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn detect_ram() -> Option<u64> {
    use std::process::Command;
    let out = Command::new("sysctl").args(["-n", "hw.memsize"]).output().ok()?;
    let s = std::str::from_utf8(&out.stdout).ok()?.trim();
    s.parse().ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_ram() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(ram: u64, disk: u64) -> ModelRequirements {
        ModelRequirements {
            ram_bytes:    ram,
            vram_bytes:   0,
            disk_bytes:   disk,
            arch:         Vec::new(),
            gpu_required: false,
        }
    }

    fn hw(ram: u64, disk: u64) -> HwProfile {
        HwProfile {
            ram_bytes:       ram,
            disk_free_bytes: disk,
            vram_bytes:      0,
            arch:            ModelArch::X86_64,
            has_gpu:         false,
        }
    }

    #[test]
    fn ram_floor_enforced() {
        assert!(matches!(
            req(8 << 30, 0).satisfied_by(&hw(4 << 30, 0)),
            Err(RequirementsUnmet::Ram { .. })
        ));
    }

    #[test]
    fn disk_floor_enforced() {
        let mut r = req(0, 10 << 30);
        r.ram_bytes = 0;
        assert!(matches!(
            r.satisfied_by(&hw(16 << 30, 1 << 30)),
            Err(RequirementsUnmet::Disk { .. })
        ));
    }

    #[test]
    fn gpu_required_without_gpu_fails() {
        let mut r = req(0, 0);
        r.gpu_required = true;
        assert!(matches!(
            r.satisfied_by(&hw(16 << 30, 100 << 30)),
            Err(RequirementsUnmet::GpuMissing)
        ));
    }

    #[test]
    fn arch_filter_enforced() {
        let mut r = req(0, 0);
        r.arch = vec![ModelArch::Riscv64];
        assert!(matches!(
            r.satisfied_by(&hw(16 << 30, 100 << 30)),
            Err(RequirementsUnmet::Arch { .. })
        ));
    }

    #[test]
    fn fully_satisfied() {
        assert!(req(8 << 30, 4 << 30).satisfied_by(&hw(16 << 30, 100 << 30)).is_ok());
    }
}
