//! Brings up the guest's network interfaces, with the three rtnetlink requests that takes.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::errno::Errno;
use nix::libc;
use nix::net::if_::if_nametoindex;
use nix::sys::socket::{AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, recv, send, socket};

use crate::params::Params;

/// The interface Firecracker gives the guest.
const INTERFACE: &str = "eth0";

/// Brings up loopback and, if the host gave an address, the network interface with its default route.
pub fn configure(params: &Params) -> Result<(), String> {
    let mut netlink = Netlink::open().map_err(|err| format!("netlink: {err}"))?;
    let loopback = index("lo")?;
    netlink.set_up(loopback).map_err(|err| format!("bring up lo: {err}"))?;
    let Some((address, prefix)) = params.address else {
        return Ok(());
    };
    let interface = index(INTERFACE)?;
    netlink
        .set_up(interface)
        .map_err(|err| format!("bring up {INTERFACE}: {err}"))?;
    netlink
        .add_address(interface, address, prefix)
        .map_err(|err| format!("add {address}/{prefix} to {INTERFACE}: {err}"))?;
    if let Some(gateway) = params.gateway {
        netlink
            .add_default_route(interface, gateway)
            .map_err(|err| format!("default route via {gateway}: {err}"))?;
    }
    Ok(())
}

fn index(name: &str) -> Result<u32, String> {
    if_nametoindex(name).map_err(|err| format!("interface {name}: {}", err.desc()))
}

struct Netlink {
    socket: OwnedFd,
    sequence: u32,
}

impl Netlink {
    fn open() -> io::Result<Self> {
        let socket = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkRoute,
        )?;
        Ok(Self { socket, sequence: 0 })
    }

    fn set_up(&mut self, index: u32) -> io::Result<()> {
        let up = (libc::IFF_UP as u32).to_ne_bytes();
        // struct ifinfomsg: family, padding, type, index, flags, change
        let body = [&[0; 4][..], &index.to_ne_bytes(), &up, &up].concat();
        self.request(libc::RTM_NEWLINK, 0, &body)
    }

    fn add_address(&mut self, index: u32, address: Ipv4Addr, prefix: u8) -> io::Result<()> {
        // struct ifaddrmsg: family, prefix length, flags, scope, index
        let mut body = vec![libc::AF_INET as u8, prefix, 0, libc::RT_SCOPE_UNIVERSE];
        body.extend(index.to_ne_bytes());
        attribute(&mut body, libc::IFA_LOCAL, &address.octets());
        attribute(&mut body, libc::IFA_ADDRESS, &address.octets());
        self.request(libc::RTM_NEWADDR, libc::NLM_F_CREATE | libc::NLM_F_REPLACE, &body)
    }

    fn add_default_route(&mut self, index: u32, gateway: Ipv4Addr) -> io::Result<()> {
        // struct rtmsg: family, destination length, source length, tos, table, protocol, scope, type, flags
        let mut body = vec![
            libc::AF_INET as u8,
            0,
            0,
            0,
            libc::RT_TABLE_MAIN,
            libc::RTPROT_BOOT,
            libc::RT_SCOPE_UNIVERSE,
            libc::RTN_UNICAST,
        ];
        body.extend([0; 4]);
        attribute(&mut body, libc::RTA_GATEWAY, &gateway.octets());
        attribute(&mut body, libc::RTA_OIF, &index.to_ne_bytes());
        self.request(libc::RTM_NEWROUTE, libc::NLM_F_CREATE | libc::NLM_F_REPLACE, &body)
    }

    /// Sends one request and waits for the kernel's answer to it.
    fn request(&mut self, kind: u16, flags: i32, body: &[u8]) -> io::Result<()> {
        self.sequence += 1;
        let message = message(kind, libc::NLM_F_REQUEST | libc::NLM_F_ACK | flags, self.sequence, body);
        send(self.socket.as_raw_fd(), &message, MsgFlags::empty())?;
        let mut buf = [0; 4096];
        loop {
            let n = match recv(self.socket.as_raw_fd(), &mut buf, MsgFlags::empty()) {
                Err(Errno::EINTR) => continue,
                result => result?,
            };
            if let Some(errno) = acknowledged(&buf[..n], self.sequence) {
                return match errno {
                    0 => Ok(()),
                    errno => Err(io::Error::from_raw_os_error(errno)),
                };
            }
        }
    }
}

/// A `struct nlmsghdr` and the body behind it.
fn message(kind: u16, flags: i32, sequence: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend((16 + body.len() as u32).to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend((flags as u16).to_ne_bytes());
    out.extend(sequence.to_ne_bytes());
    out.extend([0; 4]); // from us: the kernel fills in the port
    out.extend(body);
    out
}

/// Appends a `struct rtattr` with its value, padded to four bytes.
fn attribute(body: &mut Vec<u8>, kind: u16, value: &[u8]) {
    body.extend((4 + value.len() as u16).to_ne_bytes());
    body.extend(kind.to_ne_bytes());
    body.extend(value);
    body.resize(body.len().next_multiple_of(4), 0);
}

/// The errno in the acknowledgement of request `sequence`, 0 for success, if it is among the messages in `buf`.
fn acknowledged(mut buf: &[u8], sequence: u32) -> Option<i32> {
    let word = |bytes: &[u8], at: usize| Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    loop {
        let len = word(buf, 0)? as usize;
        let kind = u16::from_ne_bytes(buf.get(4..6)?.try_into().ok()?);
        if i32::from(kind) == libc::NLMSG_ERROR && word(buf, 8)? == sequence {
            return Some(word(buf, 16)?.cast_signed().wrapping_neg());
        }
        buf = buf.get(len.max(16).next_multiple_of(4)..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acknowledgements() {
        let error = |sequence: u32, errno: i32| {
            message(
                libc::NLMSG_ERROR as u16,
                0,
                sequence,
                &[(-errno).to_ne_bytes(), [0; 4]].concat(),
            )
        };
        let other = message(libc::RTM_NEWLINK, 0, 0, &[0; 16]);
        for (name, buf, want) in [
            ("success", error(3, 0), Some(0)),
            ("failure", error(3, libc::EEXIST), Some(libc::EEXIST)),
            ("behind another message", [other.clone(), error(3, 0)].concat(), Some(0)),
            ("of another request", error(2, 0), None),
            ("another message", other, None),
            ("cut", error(3, 0)[..18].to_vec(), None),
            ("nothing", vec![], None),
            ("length 0", vec![0; 64], None),
        ] {
            assert_eq!(acknowledged(&buf, 3), want, "{name}");
        }
    }

    #[test]
    fn attributes_are_padded() {
        let mut body = Vec::new();
        attribute(&mut body, 1, &[7]);
        assert_eq!(
            body,
            [&5u16.to_ne_bytes()[..], &1u16.to_ne_bytes(), &[7, 0, 0, 0]].concat()
        );
    }

    #[test]
    fn the_kernel_accepts_the_requests() {
        // Loopback exists everywhere. Bringing it up needs no rights where it is up; elsewhere this is refused.
        let mut netlink = Netlink::open().expect("netlink");
        match netlink.set_up(index("lo").expect("lo")) {
            Ok(()) => {}
            Err(err) => assert_eq!(err.raw_os_error(), Some(libc::EPERM), "{err}"),
        }
    }
}
