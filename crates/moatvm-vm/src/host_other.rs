//! What `host_linux.rs` offers, on systems without Firecracker. Nothing here can be made, so nothing can be called.

use std::fs::File;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::{Counters, Denial, Error, Forgotten, HostConfig, NewVm, Result, VmSpec};

/// This machine as a place for VMs.
#[derive(Debug)]
pub enum Host {}

impl Host {
    /// Returns an error: there is no backend for this system yet.
    pub fn open(_: HostConfig) -> Result<Self> {
        Err(Error::Unsupported("microVMs run only on Linux and macOS".to_owned()))
    }

    /// See the Linux version.
    pub fn problems(&self) -> &[Error] {
        match *self {}
    }

    /// See the Linux version.
    pub fn base(&self, _: u32, _: &File, _: u64, _: &dyn Fn() -> io::Result<()>) -> Result<Base> {
        match *self {}
    }

    /// Returns an error: there are no copies.
    pub fn forget(_: &Path, _: u32, _: &dyn Fn() -> io::Result<()>) -> Result<Forgotten> {
        Err(Error::Unsupported("only Linux has copies of images".to_owned()))
    }

    /// See the Linux version.
    pub fn prepare(&self, _: &VmSpec, _: Base) -> Result<NewVm> {
        match *self {}
    }
}

/// A copy of an image that VMs share.
#[derive(Debug)]
pub enum Base {}

/// A VM that has everything but a running hypervisor.
#[derive(Debug)]
pub enum Prepared {}

impl Prepared {
    /// See the Linux version.
    pub fn name(&self) -> String {
        match *self {}
    }

    /// See the Linux version.
    pub fn boot(self) -> Result<Vm> {
        match self {}
    }
}

/// A running VM.
#[derive(Debug)]
pub enum Vm {}

impl Vm {
    /// See the Linux version.
    pub fn name(&self) -> String {
        match *self {}
    }

    /// See the Linux version.
    pub fn connect(&self, _: u32) -> io::Result<UnixStream> {
        match *self {}
    }

    /// See the Linux version.
    pub fn connect_device(&self) -> io::Result<UnixStream> {
        match *self {}
    }

    /// See the Linux version.
    pub fn wait(&self, _: Option<Duration>) -> io::Result<bool> {
        match *self {}
    }

    /// See the Linux version.
    pub fn counters(&self) -> io::Result<Counters> {
        match *self {}
    }

    /// See the Linux version.
    pub fn console(&self) -> Vec<u8> {
        match *self {}
    }

    /// See the Linux version.
    pub fn kill(self) -> Result<()> {
        match self {}
    }
}

/// The packets the firewall stops.
#[derive(Debug)]
pub enum Denials {}

impl Denials {
    /// See the Linux version.
    pub fn next(&mut self, _: Duration) -> io::Result<Vec<Denial>> {
        match *self {}
    }
}
