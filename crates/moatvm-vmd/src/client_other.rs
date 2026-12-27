//! What `client_linux.rs` offers, on systems without `moat-vmd`. Nothing here can be made, so nothing can be called.

use std::fs::File;
use std::io::{self, PipeReader};
use std::os::unix::net::UnixStream;
use std::path::Path;

use moatvm_vm::{Counters, Denials, Error, Forgotten, Result, Sockets, Usage};

/// See the Linux version.
#[derive(Clone, Copy, Debug)]
pub struct Size {
    pub vcpus: u8,
    pub memory_mib: u32,
}

/// See the Linux version.
#[derive(Debug)]
pub struct NewVm {
    pub vm: Prepared,
    pub sockets: Sockets,
    pub denials: Denials,
    pub usage: Usage,
    pub notice: PipeReader,
    pub kept: bool,
}

/// Returns an error: there is no `moat-vmd` for this system.
pub fn check(_: &Path) -> Result<()> {
    Err(Error::Unsupported("microVMs run only on Linux so far".to_owned()))
}

/// Returns an error: there is no `moat-vmd` for this system.
pub fn prepare(socket: &Path, _: Size, _: u32, _: &File, _: Option<u64>) -> Result<NewVm> {
    Err(check(socket).err().unwrap_or_else(|| Error::Unsupported(String::new())))
}

/// Returns an error: there is no `moat-vmd` for this system.
pub fn forget(socket: &Path) -> Result<Forgotten> {
    check(socket).map(|()| Forgotten::default())
}

/// Returns an error: there is no `moat-vmd` for this system.
pub fn forget_kept(socket: &Path, _: u64) -> Result<bool> {
    check(socket).map(|()| false)
}

/// See the Linux version.
#[derive(Debug)]
pub enum Prepared {}

impl Prepared {
    /// See the Linux version.
    pub fn boot(self) -> Result<Vm> {
        match self {}
    }
}

/// See the Linux version.
#[derive(Debug)]
pub enum Vm {}

impl Vm {
    /// See the Linux version.
    pub fn connect(&self, _: u32) -> io::Result<UnixStream> {
        match *self {}
    }

    /// See the Linux version.
    pub fn counters(&self) -> io::Result<Counters> {
        match *self {}
    }

    /// See the Linux version.
    pub fn kill(self) -> Result<()> {
        match self {}
    }
}
