//! What a VM looks like: the caller's description and what Firecracker is told.

#![cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "much of it is only for Firecracker")
)]

use std::path::PathBuf;

use serde::Serialize;

use crate::{Error, GUEST_ADDRESS, HOST_ADDRESS, PREFIX_LENGTH, Result};

/// The guest's MAC address: locally administered, with its IPv4 address in the last four bytes.
pub const GUEST_MAC: &str = "06:00:c6:12:00:02";
/// The host's MAC address, where Moat has to answer for it itself.
#[cfg(target_os = "macos")]
pub const HOST_MAC: &str = "06:00:c6:12:00:01";
/// The name of the only interface in a VM's network namespace.
pub const TAP: &str = "tap0";
/// Firecracker's end of the vsock device, in the chroot.
pub const VSOCK: &str = "v.sock";
/// Names in the chroot.
pub const KERNEL: &str = "vmlinux";
pub const CONFIG: &str = "vm.json";
pub const BASE: &str = "base.ext4";
pub const SCRATCH: &str = "scratch.ext4";

/// Where the guest finds [`SCRATCH`]. [`BASE`] is `/dev/vda`.
const SCRATCH_DEVICE: &str = "/dev/vdb";

/// The most disks a VM can have besides those for its root file system. Every device takes an interrupt line, and Firecracker has
/// only a few of them.
pub const MAX_DISKS: usize = 8;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// The programs and directories of this machine that VMs are made with.
#[derive(Clone, Debug)]
pub struct HostConfig {
    /// Holds what running VMs have, on Linux their jails. Additional disks of VMs have to be on the same file system.
    pub dir: PathBuf,
    /// The `firecracker` binary of a release, statically linked.
    #[cfg(not(target_os = "macos"))]
    pub firecracker: PathBuf,
    /// The `jailer` binary of the same release.
    #[cfg(not(target_os = "macos"))]
    pub jailer: PathBuf,
    /// The program that is the network of a VM when it is started with [`crate::NETWORK_PROCESS`]: usually this one.
    #[cfg(target_os = "macos")]
    pub network_process: PathBuf,
    /// The guest kernel: an uncompressed `vmlinux`, or `Image` on aarch64.
    pub kernel: PathBuf,
    /// The program that makes ext4 file systems, from e2fsprogs 1.47.4 or newer.
    pub mke2fs: PathBuf,
}

/// One microVM.
#[derive(Clone, Debug)]
pub struct VmSpec {
    /// The size in bytes of the disk for everything the guest writes to its root file system. It is gone with the VM, and
    /// takes space on the host only once the guest writes it.
    pub scratch_size: u64,
    /// More disks, in the guest `/dev/vdc`, `/dev/vdd` and so on. These files stay.
    pub disks: Vec<Disk>,
    /// The guest's host name.
    pub hostname: String,
    /// The first process in the guest.
    pub init: String,
    /// The number of virtual CPUs, which is also what the VM may use of the host's.
    pub vcpus: u8,
    /// The guest's memory in MiB.
    pub memory_mib: u32,
    /// Bytes per second that each disk may read and write together. This limit and the next two are not there on macOS.
    pub disk_bandwidth: u64,
    /// Operations per second of each disk.
    pub disk_operations: u64,
    /// Bytes per second in each direction of the network.
    pub network_bandwidth: u64,
    /// Turns on the serial console and keeps the last of what the guest writes to it ([`crate::Vm::console`]).
    pub console: bool,
}

/// A disk that outlives the VM.
#[derive(Clone, Debug)]
pub struct Disk {
    /// The image file, on the file system of [`HostConfig::dir`]. A writable one belongs to the VM's user afterwards; a
    /// read-only one has to be readable for everybody and keeps its owner, unless that is the user of an earlier VM:
    /// then it belongs to root afterwards.
    pub path: PathBuf,
    /// Whether the guest can only read it.
    pub read_only: bool,
}

impl Default for VmSpec {
    /// A VM with 2 CPUs, 4 GiB of memory and room for 10 GiB of what it writes.
    fn default() -> Self {
        Self {
            scratch_size: 10 * GIB,
            disks: Vec::new(),
            hostname: "moat".to_owned(),
            init: "/sbin/moat-init".to_owned(),
            vcpus: 2,
            memory_mib: 4096,
            disk_bandwidth: 400 * 1000 * 1000,
            disk_operations: 20_000,
            network_bandwidth: 125 * 1000 * 1000,
            console: false,
        }
    }
}

impl VmSpec {
    /// Refuses what Firecracker would refuse, or what would mean something else on the kernel's command line.
    pub fn check(&self) -> Result<()> {
        let bad = |what: &str| Err(Error::Invalid(what.to_owned()));
        if !(1..=32).contains(&self.vcpus) {
            return bad("a VM has 1 to 32 CPUs");
        }
        if self.memory_mib < 128 {
            return bad("a VM needs at least 128 MiB of memory");
        }
        if self.scratch_size < 16 * MIB || !self.scratch_size.is_multiple_of(MIB) {
            return bad("the disk for what a VM writes has at least 16 MiB, and whole ones");
        }
        if self.disks.len() > MAX_DISKS {
            return Err(Error::Invalid(format!(
                "a VM has at most {MAX_DISKS} disks besides those for its root file system"
            )));
        }
        let label = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        if self.hostname.is_empty() || self.hostname.len() > 63 || !self.hostname.bytes().all(label) {
            return bad("the host name is 1 to 63 letters, digits and hyphens");
        }
        let path = |b: u8| b.is_ascii_alphanumeric() || b"/._-".contains(&b);
        if !self.init.starts_with('/') || self.init.len() > 256 || !self.init.bytes().all(path) {
            return bad("the init process is an absolute path of letters, digits and ._-");
        }
        if self.disk_bandwidth == 0 || self.disk_operations == 0 || self.network_bandwidth == 0 {
            return bad("a rate limit of 0 would stop the VM");
        }
        Ok(())
    }

    /// `cpu.max` of the VM's cgroup: as much time as the guest has CPUs.
    pub fn cpu_max(&self) -> String {
        const PERIOD: u32 = 100_000;
        format!("{} {PERIOD}", u32::from(self.vcpus) * PERIOD)
    }

    /// `memory.max` of the VM's cgroup. Besides the guest's memory it counts Firecracker, the page tables for the
    /// guest's memory (4 MiB per GiB) and the page cache of the disks: with too little room for that, a guest that
    /// writes faster than the disk does gets Firecracker killed.
    pub fn memory_max(&self) -> u64 {
        let guest = u64::from(self.memory_mib) * MIB;
        guest + guest / 256 + GIB / 2
    }

    /// Firecracker's configuration file.
    pub fn firecracker_config(&self) -> Result<Vec<u8>> {
        let disk_limit = RateLimiter {
            bandwidth: Some(TokenBucket::per_second(self.disk_bandwidth)),
            ops: Some(TokenBucket::per_second(self.disk_operations)),
        };
        let network_limit = RateLimiter {
            bandwidth: Some(TokenBucket::per_second(self.network_bandwidth)),
            ops: None,
        };
        let base = Drive {
            drive_id: "base".to_owned(),
            path_on_host: format!("/{BASE}"),
            is_root_device: true,
            // Other VMs have the same file.
            is_read_only: true,
            cache_type: "Unsafe",
            rate_limiter: disk_limit,
        };
        let scratch = Drive {
            drive_id: "scratch".to_owned(),
            path_on_host: format!("/{SCRATCH}"),
            is_root_device: false,
            is_read_only: false,
            // Nobody reads this disk after the VM, so the guest's flushes need not reach the host's disk.
            cache_type: "Unsafe",
            rate_limiter: disk_limit,
        };
        let more = self.disks.iter().enumerate().map(|(i, disk)| Drive {
            drive_id: format!("disk{i}"),
            path_on_host: format!("/{}", disk_name(i)),
            is_root_device: false,
            is_read_only: disk.read_only,
            cache_type: "Writeback",
            rate_limiter: disk_limit,
        });
        let config = Config {
            boot_source: BootSource {
                kernel_image_path: format!("/{KERNEL}"),
                boot_args: self.boot_args(),
            },
            drives: [base, scratch].into_iter().chain(more).collect(),
            machine_config: MachineConfig {
                vcpu_count: self.vcpus,
                mem_size_mib: self.memory_mib,
            },
            network_interfaces: [NetworkInterface {
                iface_id: "eth0",
                host_dev_name: TAP,
                guest_mac: GUEST_MAC,
                rx_rate_limiter: network_limit,
                tx_rate_limiter: network_limit,
            }],
            vsock: Vsock {
                guest_cid: 3,
                uds_path: format!("/{VSOCK}"),
            },
            entropy: Entropy {},
        };
        serde_json::to_vec_pretty(&config).map_err(|e| Error::Invalid(format!("Firecracker configuration: {e}")))
    }

    fn boot_args(&self) -> String {
        let console = if self.console {
            "console=ttyS0"
        } else {
            // Without a serial port there is nothing the guest could flood the host with.
            "8250.nr_uarts=0 quiet"
        };
        format!("{console} reboot=k panic=1 pci=off {}", self.guest_args())
    }

    /// For Virtualization.framework, which names no root device and has a console only if there is a device for it.
    #[cfg(any(target_os = "macos", test))]
    pub fn boot_args_macos(&self) -> String {
        let console = if self.console { "console=hvc0" } else { "quiet" };
        format!("{console} panic=-1 root=/dev/vda {}", self.guest_args())
    }

    /// What the guest needs to know, whatever it runs on.
    fn guest_args(&self) -> String {
        format!(
            "ro init={} moat.scratch={SCRATCH_DEVICE} moat.hostname={} moat.ip={GUEST_ADDRESS}/{PREFIX_LENGTH} \
             moat.gw={HOST_ADDRESS} moat.dns={HOST_ADDRESS}",
            self.init, self.hostname
        )
    }
}

/// The name of additional disk number `i` in the chroot.
pub fn disk_name(i: usize) -> String {
    format!("disk{i}.img")
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct Config {
    boot_source: BootSource,
    drives: Vec<Drive>,
    machine_config: MachineConfig,
    network_interfaces: [NetworkInterface; 1],
    vsock: Vsock,
    entropy: Entropy,
}

#[derive(Serialize)]
struct BootSource {
    kernel_image_path: String,
    boot_args: String,
}

#[derive(Serialize)]
struct Drive {
    drive_id: String,
    path_on_host: String,
    is_root_device: bool,
    is_read_only: bool,
    cache_type: &'static str,
    rate_limiter: RateLimiter,
}

#[derive(Serialize)]
struct MachineConfig {
    vcpu_count: u8,
    mem_size_mib: u32,
}

#[derive(Serialize)]
struct NetworkInterface {
    iface_id: &'static str,
    host_dev_name: &'static str,
    guest_mac: &'static str,
    rx_rate_limiter: RateLimiter,
    tx_rate_limiter: RateLimiter,
}

#[derive(Serialize)]
struct Vsock {
    guest_cid: u32,
    uds_path: String,
}

/// A random number generator for the guest, which has few other sources right after boot.
#[derive(Serialize)]
struct Entropy {}

#[derive(Clone, Copy, Serialize)]
struct RateLimiter {
    bandwidth: Option<TokenBucket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ops: Option<TokenBucket>,
}

#[derive(Clone, Copy, Serialize)]
struct TokenBucket {
    size: u64,
    /// In milliseconds.
    refill_time: u64,
}

impl TokenBucket {
    fn per_second(size: u64) -> Self {
        Self {
            size,
            refill_time: 1000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(f: impl FnOnce(&mut VmSpec)) -> VmSpec {
        let mut spec = VmSpec::default();
        f(&mut spec);
        spec
    }

    #[test]
    fn check() {
        assert!(change(|_| {}).check().is_ok());
        for (name, spec) in [
            ("no CPU", change(|s| s.vcpus = 0)),
            ("too many CPUs", change(|s| s.vcpus = 33)),
            ("too little memory", change(|s| s.memory_mib = 64)),
            ("no host name", change(|s| s.hostname = String::new())),
            (
                "a boot parameter in the host name",
                change(|s| s.hostname = "x init=/bin/sh".to_owned()),
            ),
            (
                "a boot parameter in the init path",
                change(|s| s.init = "/x console=ttyS0".to_owned()),
            ),
            ("a relative init path", change(|s| s.init = "bin/sh".to_owned())),
            (
                "too many disks",
                change(|s| {
                    let disk = Disk {
                        path: "/x".into(),
                        read_only: true,
                    };
                    s.disks = vec![disk; MAX_DISKS + 1];
                }),
            ),
            ("no room", change(|s| s.scratch_size = 0)),
            ("half a sector", change(|s| s.scratch_size += 256)),
            ("no bandwidth", change(|s| s.network_bandwidth = 0)),
        ] {
            assert!(spec.check().is_err(), "{name} must be refused");
        }
    }

    #[test]
    fn limits() {
        let spec = change(|s| (s.vcpus, s.memory_mib) = (3, 1024));
        assert_eq!(spec.cpu_max(), "300000 100000");
        assert_eq!(spec.memory_max(), (1024 + 4 + 512) << 20);
    }

    #[test]
    fn firecracker_config() {
        let spec = change(|s| {
            s.disks = vec![
                Disk {
                    path: "/cache/a".into(),
                    read_only: false,
                },
                Disk {
                    path: "/cache/b".into(),
                    read_only: true,
                },
            ];
        });
        let json = spec.firecracker_config().expect("valid");
        let config: serde_json::Value = serde_json::from_slice(&json).expect("JSON");
        assert_eq!(
            config["boot-source"]["boot_args"],
            "8250.nr_uarts=0 quiet reboot=k panic=1 pci=off ro init=/sbin/moat-init moat.scratch=/dev/vdb \
             moat.hostname=moat moat.ip=198.18.0.2/30 moat.gw=198.18.0.1 moat.dns=198.18.0.1"
        );
        let drives: Vec<_> = config["drives"].as_array().expect("a list").iter().collect();
        let paths: Vec<_> = drives.iter().map(|d| d["path_on_host"].as_str()).collect();
        assert_eq!(
            paths,
            ["/base.ext4", "/scratch.ext4", "/disk0.img", "/disk1.img"].map(Some)
        );
        let read_only: Vec<_> = drives.iter().map(|d| d["is_read_only"].as_bool()).collect();
        assert_eq!(read_only, [true, false, false, true].map(Some));
        assert_eq!(config["network-interfaces"].as_array().map(Vec::len), Some(1));
        assert_eq!(config["machine-config"]["mem_size_mib"], 4096);
        let text = String::from_utf8(json).expect("UTF-8");
        assert!(
            !text.contains("/cache"),
            "paths of the host have no business in the jail: {text}"
        );
    }

    #[test]
    fn mac_holds_the_address() {
        let [a, b, c, d] = GUEST_ADDRESS.octets();
        assert_eq!(GUEST_MAC, format!("06:00:{a:02x}:{b:02x}:{c:02x}:{d:02x}"));
    }

    #[test]
    fn the_command_line_on_macos() {
        let mut spec = VmSpec::default();
        let guest = "ro init=/sbin/moat-init moat.scratch=/dev/vdb moat.hostname=moat moat.ip=198.18.0.2/30 \
                     moat.gw=198.18.0.1 moat.dns=198.18.0.1";
        assert_eq!(spec.boot_args_macos(), format!("quiet panic=-1 root=/dev/vda {guest}"));
        spec.console = true;
        assert!(spec.boot_args_macos().starts_with("console=hvc0 panic=-1 "));
    }
}
