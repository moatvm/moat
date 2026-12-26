//! Apple's Virtualization.framework, as little of it as a VM needs, behind functions that are safe to call.
//!
//! **All unsafe code of the macOS backend is in this file.** The bindings mark nearly every call as unsafe, because they
//! are generated and nobody has looked at what each one demands. The two demands that Apple makes are kept here:
//!
//! - After it was made, a `VZVirtualMachine` is only used on the queue it was made with. It never leaves [`Machine`],
//!   whose methods all go through [`Machine::on_queue`], and it is also released there.
//! - Everything else is used by one thread, which makes the configuration and drops it again.

#![allow(unsafe_code, reason = "Apple's framework has only bindings that are unsafe to call")]

use std::io;
use std::os::fd::{BorrowedFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use block2::{DynBlock, RcBlock};
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::AllocAnyThread;
use objc2::rc::Retained;
use objc2_foundation::{NSArray, NSError, NSFileHandle, NSString, NSURL};
use objc2_virtualization::{
    VZDiskImageCachingMode, VZDiskImageStorageDeviceAttachment, VZDiskImageSynchronizationMode,
    VZFileHandleNetworkDeviceAttachment, VZFileHandleSerialPortAttachment, VZLinuxBootLoader, VZMACAddress,
    VZStorageDeviceConfiguration, VZVirtioBlockDeviceConfiguration, VZVirtioConsoleDeviceSerialPortConfiguration,
    VZVirtioEntropyDeviceConfiguration, VZVirtioNetworkDeviceConfiguration, VZVirtioSocketConnection,
    VZVirtioSocketDevice, VZVirtioSocketDeviceConfiguration, VZVirtualMachine, VZVirtualMachineConfiguration,
    VZVirtualMachineState,
};

/// How long the framework may take to start or to stop a VM.
const PATIENCE: Duration = Duration::from_secs(30);

/// What a VM is made of.
pub struct Hardware {
    pub kernel: PathBuf,
    pub command_line: String,
    pub cpus: u8,
    pub memory: u64,
    /// The disk with the root file system, which the guest can only read.
    pub base: PathBuf,
    /// The disk for what the guest writes. Nobody reads it after the VM.
    pub scratch: PathBuf,
    /// More disks, and whether the guest may only read them.
    pub disks: Vec<(PathBuf, bool)>,
    /// A connected datagram socket for Ethernet frames.
    pub frames: OwnedFd,
    pub mac: String,
    /// Where the console goes.
    pub console: Option<OwnedFd>,
}

/// A VM. Dropping it does not end the VM: [`Machine::stop`] does.
pub struct Machine {
    /// `None` only while it is dropped.
    vm: Option<OnQueue<Retained<VZVirtualMachine>>>,
    queue: DispatchRetained<DispatchQueue>,
}

/// Something that is only used on the queue of the VM.
struct OnQueue<T>(T);

// SAFETY: whoever has one can only move it. What is in it is reached through `Machine::on_queue`, which runs one piece of
// code at a time.
unsafe impl<T> Send for OnQueue<T> {}
// SAFETY: as above.
unsafe impl<T> Sync for OnQueue<T> {}

impl<T> OnQueue<T> {
    /// A method, so that a closure takes the whole and not only what is in it.
    fn into_inner(self) -> T {
        self.0
    }
}

impl Machine {
    /// Whether this Mac can run VMs.
    pub fn is_supported() -> bool {
        // SAFETY: a class method without arguments.
        unsafe { VZVirtualMachine::isSupported() }
    }

    /// Makes a VM that does not run yet.
    pub fn new(hardware: Hardware) -> io::Result<Self> {
        let configuration = configure(hardware)?;
        let queue = DispatchQueue::new("moat.vm", None);
        // SAFETY: the configuration is valid, and the queue is a serial one.
        let vm =
            unsafe { VZVirtualMachine::initWithConfiguration_queue(VZVirtualMachine::alloc(), &configuration, &queue) };
        Ok(Self {
            vm: Some(OnQueue(vm)),
            queue,
        })
    }

    /// Runs `f` on the queue and waits for what it sends, then or later.
    fn on_queue<T: Send + 'static>(
        &self,
        timeout: Duration,
        f: impl FnOnce(&VZVirtualMachine, mpsc::Sender<T>),
    ) -> io::Result<T> {
        let Some(vm) = &self.vm else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        let (sender, receiver) = mpsc::channel();
        let job = OnQueue((f, sender));
        self.queue.exec_sync(move || {
            let (f, sender) = job.into_inner();
            f(&vm.0, sender);
        });
        receiver
            .recv_timeout(timeout)
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "macOS does not answer about the VM"))
    }

    /// Calls a method that reports its end to a block.
    fn call(&self, f: impl FnOnce(&VZVirtualMachine, &DynBlock<dyn Fn(*mut NSError)>)) -> io::Result<()> {
        let error = self.on_queue(PATIENCE, |vm, sender| {
            let done = RcBlock::new(move |error: *mut NSError| {
                let _ = sender.send(message(error));
            });
            f(vm, &done);
        })?;
        error.map_or(Ok(()), |error| Err(io::Error::other(error)))
    }

    pub fn start(&self) -> io::Result<()> {
        // SAFETY: on its queue. The framework keeps the block as long as it needs it.
        self.call(|vm, done| unsafe { vm.startWithCompletionHandler(done) })
    }

    /// Ends the VM at once, as if somebody had pulled the plug. It is no error if it has ended already.
    pub fn stop(&self) -> io::Result<()> {
        if self.has_ended()? {
            return Ok(());
        }
        // SAFETY: as for `start`.
        let stopped = self.call(|vm, done| unsafe { vm.stopWithCompletionHandler(done) });
        // It may have ended by itself in between.
        stopped.or_else(|e| if self.has_ended()? { Ok(()) } else { Err(e) })
    }

    pub fn has_ended(&self) -> io::Result<bool> {
        self.on_queue(PATIENCE, |vm, sender| {
            // SAFETY: on its queue.
            let state = unsafe { vm.state() };
            let _ = sender.send(matches!(
                state,
                VZVirtualMachineState::Stopped | VZVirtualMachineState::Error
            ));
        })
    }

    /// Connects to a vsock port in the guest.
    pub fn connect(&self, port: u32, timeout: Duration) -> io::Result<UnixStream> {
        let connected = self.on_queue(timeout, |vm, sender| {
            // SAFETY: on its queue. There is exactly one socket device, and it is of this class: `configure` made it.
            unsafe {
                let devices = vm.socketDevices();
                let Some(device) = devices.firstObject() else { return };
                let device: Retained<VZVirtioSocketDevice> = Retained::cast_unchecked(device);
                let done = RcBlock::new(move |connection: *mut VZVirtioSocketConnection, error: *mut NSError| {
                    // If nobody waits any more, the descriptor is dropped here, and that closes it.
                    let _ = sender.send(descriptor(connection, error));
                });
                device.connectToPort_completionHandler(port, &done);
            }
        })?;
        // Only the name says Unix: std has no type for vsock, and reads, writes and timeouts are the same.
        connected
            .map(UnixStream::from)
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e))
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if let Some(vm) = self.vm.take() {
            self.queue.exec_sync(move || drop(vm.into_inner()));
        }
    }
}

/// A descriptor of our own for a connection: the framework closes its own when the connection object goes away.
///
/// # Safety
///
/// Both are what the framework hands to a completion handler: valid objects or null.
unsafe fn descriptor(connection: *mut VZVirtioSocketConnection, error: *mut NSError) -> Result<OwnedFd, String> {
    // SAFETY: see above.
    let Some(connection) = (unsafe { connection.as_ref() }) else {
        return Err(message(error).unwrap_or_else(|| "nobody listens there".to_owned()));
    };
    // SAFETY: the descriptor is open as long as the connection is there, and -1 once it is closed.
    let borrowed = unsafe {
        match connection.fileDescriptor() {
            -1 => return Err("it is closed already".to_owned()),
            open => BorrowedFd::borrow_raw(open),
        }
    };
    borrowed.try_clone_to_owned().map_err(|e| e.to_string())
}

/// What an error of a completion handler says. `None` for null, which means success.
fn message(error: *mut NSError) -> Option<String> {
    // SAFETY: the framework hands out valid errors or null.
    unsafe { error.as_ref() }.map(describe)
}

fn describe(error: &NSError) -> String {
    let reason = error.localizedFailureReason();
    let description = error.localizedDescription().to_string();
    match reason.map(|reason| reason.to_string()) {
        Some(reason) if !description.contains(&reason) => format!("{description} {reason}"),
        _ => description,
    }
}

fn url(path: &Path) -> io::Result<Retained<NSURL>> {
    let text = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a path is not UTF-8"))?;
    Ok(NSURL::fileURLWithPath(&NSString::from_str(text)))
}

/// Hands a descriptor over. It is closed when nobody uses the handle any more.
fn handle(descriptor: OwnedFd) -> Retained<NSFileHandle> {
    NSFileHandle::initWithFileDescriptor_closeOnDealloc(NSFileHandle::alloc(), descriptor.into_raw_fd(), true)
}

fn disk(path: &Path, read_only: bool, flushes: bool) -> io::Result<Retained<VZStorageDeviceConfiguration>> {
    let synchronization = if flushes {
        VZDiskImageSynchronizationMode::Fsync
    } else {
        VZDiskImageSynchronizationMode::None
    };
    // SAFETY: new objects with valid arguments.
    unsafe {
        let attachment =
            VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_cachingMode_synchronizationMode_error(
                VZDiskImageStorageDeviceAttachment::alloc(),
                &*url(path)?,
                read_only,
                VZDiskImageCachingMode::Cached,
                synchronization,
            )
            .map_err(|e| io::Error::other(format!("{}: {}", path.display(), describe(&e))))?;
        let device = VZVirtioBlockDeviceConfiguration::initWithAttachment(
            VZVirtioBlockDeviceConfiguration::alloc(),
            &attachment,
        );
        Ok(Retained::into_super(device))
    }
}

/// The devices are these and no others: no shared directories, no graphics, no audio, no USB, no memory balloon.
fn configure(hardware: Hardware) -> io::Result<Retained<VZVirtualMachineConfiguration>> {
    let mut disks = vec![
        disk(&hardware.base, true, false)?,
        disk(&hardware.scratch, false, false)?,
    ];
    for (path, read_only) in &hardware.disks {
        disks.push(disk(path, *read_only, true)?);
    }
    // SAFETY: new objects with valid arguments, which only this function has.
    unsafe {
        let boot = VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &*url(&hardware.kernel)?);
        boot.setCommandLine(&NSString::from_str(&hardware.command_line));

        let network = VZVirtioNetworkDeviceConfiguration::new();
        let frames = handle(hardware.frames);
        let attachment = VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
            VZFileHandleNetworkDeviceAttachment::alloc(),
            &frames,
        );
        network.setAttachment(Some(&attachment));
        let mac = VZMACAddress::initWithString(VZMACAddress::alloc(), &NSString::from_str(&hardware.mac))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a MAC address"))?;
        network.setMACAddress(&mac);

        let configuration = VZVirtualMachineConfiguration::new();
        configuration.setBootLoader(Some(&boot));
        configuration.setCPUCount(hardware.cpus.into());
        configuration.setMemorySize(hardware.memory);
        configuration.setStorageDevices(&NSArray::from_retained_slice(&disks));
        configuration.setNetworkDevices(&NSArray::from_retained_slice(&[Retained::into_super(network)]));
        configuration.setSocketDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            VZVirtioSocketDeviceConfiguration::new(),
        )]));
        configuration.setEntropyDevices(&NSArray::from_retained_slice(&[Retained::into_super(
            VZVirtioEntropyDeviceConfiguration::new(),
        )]));
        if let Some(console) = hardware.console {
            let port = VZVirtioConsoleDeviceSerialPortConfiguration::new();
            let attachment = VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
                VZFileHandleSerialPortAttachment::alloc(),
                None,
                Some(&handle(console)),
            );
            port.setAttachment(Some(&attachment));
            configuration.setSerialPorts(&NSArray::from_retained_slice(&[Retained::into_super(port)]));
        }
        configuration
            .validateWithError()
            .map_err(|e| io::Error::other(describe(&e)))?;
        Ok(configuration)
    }
}
