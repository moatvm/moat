//! Where the VM of a session comes from. On Linux the service `moat-vmd` makes it (`docs/vmd.md`), because that needs
//! root. On macOS this process does it itself, with the rights of the user (`docs/vm-macos.md`).

use std::fs::File;
use std::io::PipeReader;
use std::path::Path;

use moatvm_vm::{Denials, Sockets, Usage};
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
pub(crate) const MEMORY_MIB: u32 = 4096;

/// A VM that has not started yet.
pub(crate) struct NewVm {
    pub vm: system::Prepared,
    /// What the guest can connect to.
    pub sockets: Sockets,
    /// What the firewall stops.
    pub denials: Denials,
    /// What the VM takes. On macOS nobody has found out yet where to get that.
    pub usage: Option<Usage>,
    /// Closes when `moat-vmd` has to end. On macOS there is nobody who could say that.
    pub notice: Option<PipeReader>,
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

    /// Makes everything a VM needs, without starting it. It boots from `image`, and `session` is a number for its host
    /// name. `made` is not called: `moat-vmd` removes everything itself.
    pub fn prepare(&self, session: u32, image: &File, _made: &dyn Fn(&Path)) -> Result<NewVm> {
        let size = system::Size {
            vcpus: VCPUS,
            memory_mib: MEMORY_MIB,
        };
        let system::NewVm {
            vm,
            sockets,
            denials,
            usage,
            notice,
        } = system::prepare(&self.0.service, size, session, image)?;
        Ok(NewVm {
            vm,
            sockets,
            denials,
            usage: Some(usage),
            notice: Some(notice),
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
            mke2fs: machine.parts.join("mke2fs"),
        })?;
        for problem in host.problems() {
            progress(&format!("left by an earlier session: {problem}"));
        }
        Ok(Self(host))
    }

    /// Makes everything a VM needs, without starting it. It boots from `image`, and `session` is a number for its host
    /// name. `made` gets the directory of the VM as soon as there is one: this process has to remove it when it ends
    /// before the VM does.
    pub fn prepare(&self, session: u32, image: &File, made: &dyn Fn(&Path)) -> Result<NewVm> {
        let spec = VmSpec {
            vcpus: VCPUS,
            memory_mib: MEMORY_MIB,
            hostname: format!("moat-{session:06x}"),
            ..VmSpec::default()
        };
        let system::NewVm { vm, sockets, denials } = self.0.prepare(&spec, image, made)?;
        Ok(NewVm {
            vm,
            sockets,
            denials,
            usage: None,
            notice: None,
        })
    }
}
