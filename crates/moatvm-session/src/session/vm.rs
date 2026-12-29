//! Where the VM of a session comes from. On Linux the service `moat-vmd` makes it (`docs/vmd.md`), because that needs
//! root. On macOS this process does it itself, with the rights of the user (`docs/vm-macos.md`).

use std::fs::File;
use std::io::PipeReader;
use std::num::NonZeroU64;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;

use moatvm_vm::{Denials, Sockets, Usage};
#[cfg(target_os = "macos")]
use moatvm_vm::{Disk, Host, HostConfig, VmSpec, kept};
#[cfg(not(target_os = "macos"))]
use moatvm_vmd::client as system;

#[cfg(target_os = "macos")]
use crate::Error;
#[cfg(target_os = "macos")]
use crate::agent::sign_ins;
use crate::{Machine, Progress, Result};

#[cfg(target_os = "macos")]
use moatvm_vm as system;

pub(crate) use system::Vm;

/// The disk with the sign-in, which is for no other VM as long as this exists. On Linux `moat-vmd` sees to that.
#[cfg(not(target_os = "macos"))]
pub(crate) type Kept = ();
#[cfg(target_os = "macos")]
pub(crate) type Kept = kept::Kept;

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
    /// The disk with the sign-in, if the VM has it. Another one can have it. It has to go after the VM.
    pub kept: Option<Kept>,
}

/// Something that makes VMs.
#[cfg(not(target_os = "macos"))]
pub(crate) struct Source<'a>(&'a Machine);

#[cfg(not(target_os = "macos"))]
impl<'a> Source<'a> {
    /// Checks whether there can be VMs here. The error says what to do about it.
    pub fn open(machine: &'a Machine, _progress: &dyn Fn(Progress<'_>)) -> Result<Self> {
        system::check(&machine.service)?;
        Ok(Self(machine))
    }

    /// Makes everything a VM needs, without starting it. It boots from `image`, and `session` is a number for its host
    /// name. `kept` is the number of the disk with the sign-in. `made` is not called: `moat-vmd` removes everything
    /// itself.
    pub fn prepare(
        &self,
        session: u32,
        image: &File,
        kept: Option<NonZeroU64>,
        _made: &dyn Fn(&Path),
    ) -> Result<NewVm> {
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
            kept,
        } = system::prepare(&self.0.service, size, session, image, kept.map(NonZeroU64::get))?;
        Ok(NewVm {
            vm,
            sockets,
            denials,
            usage: Some(usage),
            notice: Some(notice),
            kept: kept.then_some(()),
        })
    }
}

/// Something that makes VMs.
#[cfg(target_os = "macos")]
pub(crate) struct Source {
    host: Host,
    /// The directory with the disks for sign-ins.
    kept: PathBuf,
}

#[cfg(target_os = "macos")]
impl Source {
    /// Checks whether there can be VMs here, and removes the files of those whose session was killed.
    pub fn open(machine: &Machine, progress: &dyn Fn(Progress<'_>)) -> Result<Self> {
        let host = Host::open(HostConfig {
            dir: machine.state.join("vms"),
            network_process: machine.program.clone(),
            kernel: machine.parts.join("vmlinux"),
            mke2fs: machine.parts.join("mke2fs"),
        })?;
        for problem in host.problems() {
            progress(Progress::Note(&format!("left by an earlier session: {problem}")));
        }
        let kept = sign_ins::disks(&machine.state)?;
        if let Err(e) = kept::remove_old(&kept) {
            progress(Progress::Note(&format!("an old sign-in is still there: {e}")));
        }
        Ok(Self { host, kept })
    }

    /// Makes everything a VM needs, without starting it. It boots from `image`, and `session` is a number for its host
    /// name. `kept` is the number of the disk with the sign-in. `made` gets the directory of the VM as soon as there is
    /// one: this process has to remove it when it ends before the VM does.
    pub fn prepare(&self, session: u32, image: &File, kept: Option<NonZeroU64>, made: &dyn Fn(&Path)) -> Result<NewVm> {
        let kept = match kept {
            None => None,
            Some(number) => {
                kept::take(&self.kept, number.get()).map_err(|e| Error::io("open the disk for the sign-in", e))?
            }
        };
        let disks = kept.as_ref().map(|kept| Disk {
            path: kept.path().to_owned(),
            read_only: false,
        });
        let spec = VmSpec {
            vcpus: VCPUS,
            memory_mib: MEMORY_MIB,
            hostname: format!("moat-{session:06x}"),
            disks: disks.into_iter().collect(),
            ..VmSpec::default()
        };
        let system::NewVm { vm, sockets, denials } = self.host.prepare(&spec, image, made)?;
        Ok(NewVm {
            vm,
            sockets,
            denials,
            usage: None,
            notice: None,
            kept,
        })
    }
}
