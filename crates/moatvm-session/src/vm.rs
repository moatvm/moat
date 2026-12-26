//! Where the VM of a session comes from. On Linux the service `moat-vmd` makes it (`docs/vmd.md`), because that needs
//! root. On macOS this process does it itself, with the rights of the user (`docs/vm-macos.md`).

use std::fs::File;
use std::io::PipeReader;
use std::path::PathBuf;

use moatvm_vm::{Denials, Sockets};
#[cfg(target_os = "macos")]
use moatvm_vm::{Host, HostConfig, VmSpec};
#[cfg(not(target_os = "macos"))]
use moatvm_vmd::client as system;

use crate::{Machine, Result};

#[cfg(target_os = "macos")]
use moatvm_vm as system;

pub(crate) use system::Vm;

/// What a VM gets.
const VCPUS: u8 = 2;
const MEMORY_MIB: u32 = 4096;

/// A VM that has not started yet.
pub(crate) struct NewVm {
    pub vm: system::Prepared,
    /// What the guest can connect to.
    pub sockets: Sockets,
    /// What the firewall stops.
    pub denials: Denials,
    /// Closes when `moat-vmd` has to end. On macOS there is nobody who could say that.
    pub notice: Option<PipeReader>,
    /// What this process has to remove when it ends before the VM does. On Linux `moat-vmd` removes everything.
    pub files: Option<PathBuf>,
}

/// Something that makes VMs.
#[cfg(not(target_os = "macos"))]
pub(crate) struct Source<'a>(&'a Machine);

#[cfg(not(target_os = "macos"))]
impl<'a> Source<'a> {
    /// Checks whether there can be VMs here. The error says what to do about it.
    pub fn open(machine: &'a Machine, _progress: &dyn Fn(&str)) -> Result<Self> {
        system::check(&machine.service)?;
        Ok(Self(machine))
    }

    /// Makes everything a VM needs, without starting it. It boots from a copy of `image` with `size` bytes, and
    /// `session` is a number for its host name.
    pub fn prepare(&self, session: u32, image: &File, _size: u64) -> Result<NewVm> {
        let size = system::Size {
            vcpus: VCPUS,
            memory_mib: MEMORY_MIB,
        };
        let system::NewVm {
            vm,
            sockets,
            denials,
            notice,
        } = system::prepare(&self.0.service, size, session, image)?;
        Ok(NewVm {
            vm,
            sockets,
            denials,
            notice: Some(notice),
            files: None,
        })
    }
}

/// Something that makes VMs.
#[cfg(target_os = "macos")]
pub(crate) struct Source(Host);

#[cfg(target_os = "macos")]
impl Source {
    /// Checks whether there can be VMs here, and removes the files of those whose session was killed.
    pub fn open(machine: &Machine, progress: &dyn Fn(&str)) -> Result<Self> {
        let host = Host::open(HostConfig {
            dir: machine.state.join("vms"),
            network_process: machine.program.clone(),
            kernel: machine.parts.join("vmlinux"),
        })?;
        for problem in host.problems() {
            progress(&format!("left by an earlier session: {problem}"));
        }
        Ok(Self(host))
    }

    /// Makes everything a VM needs, without starting it. It boots from a copy of `image` with `size` bytes, and
    /// `session` is a number for its host name.
    pub fn prepare(&self, session: u32, image: &File, size: u64) -> Result<NewVm> {
        let mut spec = VmSpec::new(size);
        spec.vcpus = VCPUS;
        spec.memory_mib = MEMORY_MIB;
        spec.hostname = format!("moat-{session:06x}");
        let system::NewVm { vm, sockets, denials } = self.0.prepare(&spec, image)?;
        Ok(NewVm {
            files: Some(vm.dir().to_owned()),
            vm,
            sockets,
            denials,
            notice: None,
        })
    }
}
