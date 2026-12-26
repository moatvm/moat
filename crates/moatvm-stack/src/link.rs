//! The VM's network card, as smoltcp sees it.

use std::io::ErrorKind;
use std::os::unix::net::UnixDatagram;

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

/// The largest IP packet, on both sides.
pub const MTU: usize = 1500;
pub const MAX_FRAME: usize = 14 + MTU;

/// Takes one frame at a time from the filter, and sends frames to the VM.
pub struct Link {
    frames: UnixDatagram,
    incoming: Option<Vec<u8>>,
    /// A frame that the VM had no room for. As long as it is here, smoltcp gets no permission to send, so nothing is
    /// lost and has to wait a second to be sent again.
    outgoing: Option<Vec<u8>>,
}

impl Link {
    pub fn new(frames: UnixDatagram) -> Self {
        Self {
            frames,
            incoming: None,
            outgoing: None,
        }
    }

    pub fn socket(&self) -> &UnixDatagram {
        &self.frames
    }

    /// The next frame for the stack. If there is one already, it is replaced.
    pub fn deliver(&mut self, frame: &[u8]) {
        self.incoming = Some(frame.to_vec());
    }

    /// Tries again to send what the VM had no room for. Returns whether there is room now.
    pub fn flush(&mut self) -> bool {
        if let Some(frame) = self.outgoing.take() {
            send(&self.frames, &mut self.outgoing, frame);
        }
        self.outgoing.is_none()
    }
}

fn send(frames: &UnixDatagram, outgoing: &mut Option<Vec<u8>>, frame: Vec<u8>) {
    match frames.send(&frame) {
        // macOS has two ways to say that the other side is full.
        Err(e)
            if e.kind() == ErrorKind::WouldBlock
                || e.raw_os_error() == Some(rustix::io::Errno::NOBUFS.raw_os_error()) =>
        {
            // An answer to a frame that came in while another one waits is lost.
            outgoing.get_or_insert(frame);
        }
        // Other errors mean that the VM is gone, which shows when reading.
        _ => {}
    }
}

pub struct Incoming(Vec<u8>);

pub struct Outgoing<'a> {
    frames: &'a UnixDatagram,
    outgoing: &'a mut Option<Vec<u8>>,
}

impl RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, length: usize, write: F) -> R {
        let mut frame = vec![0; length];
        let result = write(&mut frame);
        if self.outgoing.is_none() {
            send(self.frames, self.outgoing, frame);
        }
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Incoming;
    type TxToken<'a> = Outgoing<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Incoming, Outgoing<'_>)> {
        let frame = self.incoming.take()?;
        let outgoing = Outgoing {
            frames: &self.frames,
            outgoing: &mut self.outgoing,
        };
        Some((Incoming(frame), outgoing))
    }

    fn transmit(&mut self, _: Instant) -> Option<Outgoing<'_>> {
        self.flush().then_some(Outgoing {
            frames: &self.frames,
            outgoing: &mut self.outgoing,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = MAX_FRAME;
        capabilities
    }
}
