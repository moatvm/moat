//! The network process: how the session process starts it, and what it does before it reads the first frame.
//!
//! It gets one socket as its standard input, and over that the sockets of the [`Inside`] and the [`Config`]. So there is
//! nothing about it in arguments or the environment, and no descriptor is inherited by accident.

use std::fs;
use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
    recvmsg, sendmsg,
};

use crate::channel::{Denials, Inside, Outside, channel};
use crate::{Config, run};

const SOCKETS: usize = 5;
/// The size of a [`Config`] in the message.
const CONFIG: usize = 25;
/// What the process says when it is locked in and has everything. Anything else is a message for the user.
const READY: u8 = 0;
/// How long that may take. It is some milliseconds.
const START: Duration = Duration::from_secs(10);
const MAX_MESSAGE: u64 = 1000;

/// The network process of a VM. Dropping it ends the process.
#[derive(Debug)]
pub struct NetworkProcess {
    child: Child,
}

impl NetworkProcess {
    /// Runs `command`, which has to call [`network_process`], and waits until it is locked in. `frames` is the network's
    /// end of [`crate::frame_sockets`].
    pub fn start(mut command: Command, frames: UnixDatagram, config: &Config) -> io::Result<(Self, Outside, Denials)> {
        let (inside, outside, denials) = channel(frames)?;
        let (ours, theirs) = UnixStream::pair()?;
        let child = command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            // Not the user's terminal, which takes commands from what is written there.
            .stderr(Stdio::null())
            // Ctrl-C is for the session.
            .process_group(0)
            .spawn()?;
        drop(command); // it holds the other end of our socket, too
        let process = Self { child };

        let descriptors = inside.into_descriptors();
        let borrowed = descriptors.each_ref().map(AsFd::as_fd);
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(SOCKETS))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        ancillary.push(SendAncillaryMessage::ScmRights(&borrowed));
        ours.set_write_timeout(Some(START))?;
        ours.set_read_timeout(Some(START))?;
        sendmsg(
            &ours,
            &[IoSlice::new(&encode(config))],
            &mut ancillary,
            SendFlags::empty(),
        )?;

        let mut answer = Vec::new();
        (&ours).take(1).read_to_end(&mut answer)?;
        if answer != [READY] {
            ours.take(MAX_MESSAGE).read_to_end(&mut answer)?;
            let message = String::from_utf8_lossy(&answer).replace(|c: char| c.is_control(), " ");
            return Err(io::Error::other(match message.as_str() {
                "" => "it ended at once",
                message => message,
            }));
        }
        // Our copies of its sockets stay open until here: macOS loses what is in a socket on its way.
        drop(descriptors);
        Ok((process, outside, denials))
    }

    /// Whether the process has ended. Without it the VM has no network.
    pub fn ended(&mut self) -> io::Result<bool> {
        Ok(self.child.try_wait()?.is_some())
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for NetworkProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What the network process does, from its start to its end: takes its sockets from standard input, locks itself in, and
/// serves the VM until the session process or the VM is gone. An error means that it could not start, and the session
/// process knows about it already.
pub fn network_process() -> Result<(), String> {
    close_inherited();
    let mut session = UnixStream::from(
        io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("standard input: {e}"))?,
    );
    let prepared = receive(&session).and_then(|prepared| lock().map(|()| prepared));
    let (inside, config) = match prepared {
        Ok(prepared) => prepared,
        Err(message) => {
            let _ = session.write_all(message.as_bytes());
            return Err(message);
        }
    };
    session
        .write_all(&[READY])
        .map_err(|e| format!("the session process: {e}"))?;
    drop(session);
    run(inside, config);
    Ok(())
}

/// Closes whatever else the session process had open. The standard library lets nothing through, but Apple's frameworks
/// and the shell of the user may have.
fn close_inherited() {
    let Ok(open) = fs::read_dir("/dev/fd") else { return };
    // One of them is the directory itself, which is closed before the loop.
    let open: Vec<i32> = open
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    for descriptor in open.into_iter().filter(|descriptor| *descriptor > 2) {
        let _ = nix::unistd::close(descriptor);
    }
}

fn receive(session: &UnixStream) -> Result<(Inside, Config), String> {
    let failed = |e: io::Error| format!("receive the sockets: {e}");
    session.set_read_timeout(Some(START)).map_err(failed)?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(SOCKETS))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let mut config = [0; CONFIG];
    let received = recvmsg(
        session,
        &mut [IoSliceMut::new(&mut config)],
        &mut ancillary,
        RecvFlags::empty(),
    )
    .map_err(|e| failed(e.into()))?;
    let mut descriptors = Vec::new();
    for message in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(more) = message {
            descriptors.extend(more);
        }
    }
    let descriptors: [OwnedFd; SOCKETS] = descriptors
        .try_into()
        .map_err(|_| "standard input is not from a session process".to_owned())?;
    if received.bytes != CONFIG {
        return Err("the session process is another version".to_owned());
    }
    Ok((Inside::from_descriptors(descriptors), decode(&config)))
}

#[cfg(target_os = "macos")]
use crate::sandbox::lock;

/// On other systems nothing locks it in, so it does not run there.
#[cfg(not(target_os = "macos"))]
fn lock() -> Result<(), String> {
    Err("the network process is for macOS only".to_owned())
}

fn encode(config: &Config) -> [u8; CONFIG] {
    let mut out = [0; CONFIG];
    out[..4].copy_from_slice(&config.host.octets());
    out[4..10].copy_from_slice(&config.host_mac);
    out[10..14].copy_from_slice(&config.guest.octets());
    out[14..20].copy_from_slice(&config.guest_mac);
    out[20] = config.prefix_length;
    out[21..].copy_from_slice(&u32::try_from(config.connections).unwrap_or(u32::MAX).to_be_bytes());
    out
}

fn decode(bytes: &[u8; CONFIG]) -> Config {
    let [
        h0,
        h1,
        h2,
        h3,
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        g0,
        g1,
        g2,
        g3,
        m0,
        m1,
        m2,
        m3,
        m4,
        m5,
        prefix_length,
        c0,
        c1,
        c2,
        c3,
    ] = *bytes;
    Config {
        host: Ipv4Addr::new(h0, h1, h2, h3),
        host_mac: [a0, a1, a2, a3, a4, a5],
        guest: Ipv4Addr::new(g0, g1, g2, g3),
        guest_mac: [m0, m1, m2, m3, m4, m5],
        prefix_length,
        connections: u32::from_be_bytes([c0, c1, c2, c3]) as usize,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::CONFIG as EXAMPLE;

    #[test]
    fn the_configuration_arrives() {
        assert_eq!(decode(&encode(&EXAMPLE)), EXAMPLE);
    }
}
