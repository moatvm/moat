//! What a VM takes from this machine. The numbers are the kernel's, so nothing in the VM can make them up.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::time::Duration;

/// These files have some kilobytes at most.
const MAX: usize = 64 << 10;

/// The files in which the kernel counts for a VM's cgroup. They can only be read, by whoever has them, and belong to this
/// VM for good: when it has ended, reading fails, also if another one has its name by then.
#[derive(Debug)]
pub struct Usage {
    /// `cpu.stat`
    pub cpu: File,
    /// `memory.stat`
    pub memory: File,
}

/// What a VM has taken so far, and what it takes now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    /// The time of all its CPUs together.
    pub cpu: Duration,
    /// The memory in bytes, without what the kernel only keeps because there is room, such as the content of disks.
    pub memory: u64,
}

impl Usage {
    /// Asks the kernel.
    pub fn read(&self) -> io::Result<Reading> {
        let find = |file, name| value(&read(file)?, name).ok_or_else(|| io::Error::other(format!("no {name}")));
        Ok(Reading {
            cpu: Duration::from_micros(find(&self.cpu, "usage_usec")?),
            memory: find(&self.memory, "anon")?,
        })
    }
}

/// The whole file from its start, wherever its position is.
fn read(file: &File) -> io::Result<String> {
    let mut buffer = vec![0; MAX];
    let mut length = 0;
    loop {
        match file.read_at(&mut buffer[length..], length as u64)? {
            0 => break,
            more => length += more,
        }
    }
    buffer.truncate(length);
    String::from_utf8(buffer).map_err(io::Error::other)
}

/// The number in the line that starts with `name`.
fn value(text: &str, name: &str) -> Option<u64> {
    let mut lines = text.lines().filter_map(|line| line.split_once(' '));
    lines.find(|(start, _)| *start == name)?.1.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn the_right_lines_are_read() {
        let dir = std::env::temp_dir().join(format!("moat-usage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create");
        let file = |name: &str, content: &str| {
            std::fs::write(dir.join(name), content).expect("write");
            File::options()
                .read(true)
                .append(true)
                .open(dir.join(name))
                .expect("open")
        };
        let usage = Usage {
            cpu: file("cpu", "usage_usec 1500000\nuser_usec 7\nnr_periods 0\n"),
            memory: file("memory", "anon_thp 1\nanon 2097152\nfile 99999999\ninactive_anon 5\n"),
        };
        let want = Reading {
            cpu: Duration::from_millis(1500),
            memory: 2 << 20,
        };
        // Again and again, without going back to the start.
        for _ in 0..2 {
            assert_eq!(usage.read().expect("read"), want);
        }
        for content in ["", "usage_usec\n", "usage_usec x\n", "usage_usec -1\n", "user_usec 1\n"] {
            let broken = Usage {
                cpu: file("broken", content),
                memory: usage.memory.try_clone().expect("clone"),
            };
            broken.read().expect_err(content);
        }
        // Far too long: it is cut off, and this comes to an end.
        let mut long = file("long", "");
        long.write_all(&vec![b'\n'; 2 * MAX]).expect("write");
        assert_eq!(read(&long).expect("read").len(), MAX);
        std::fs::remove_dir_all(&dir).expect("remove");
    }
}
