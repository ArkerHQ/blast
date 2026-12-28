//! Bounded output capture with an explicit drain acknowledgement.
//! Runs in its own session so descendants can keep writing after the command exits.
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

unsafe extern "C" {
    fn setsid() -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn poll(fds: *mut PollFd, count: Nfds, timeout: i32) -> i32;
}
#[cfg(target_os = "linux")]
type Nfds = usize;
#[cfg(target_os = "macos")]
type Nfds = u32;
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    returned: i16,
}
#[cfg(target_os = "linux")]
const NONBLOCK: i32 = 0x800;
#[cfg(target_os = "macos")]
const NONBLOCK: i32 = 4;

fn main() {
    if let Err(error) = capture() {
        eprintln!("capture: {error}");
        std::process::exit(1);
    }
}

fn capture() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--setsid") {
        if unsafe { setsid() } < 0 {
            return Err(io::Error::last_os_error());
        }
        let (start, input) = if args.get(2).map(String::as_str) == Some("--stdin") {
            let fifo = args
                .get(3)
                .ok_or_else(|| io::Error::other("missing FIFO"))?;
            (4, Some(std::fs::File::open(fifo)?))
        } else {
            (2, None)
        };
        let program = args
            .get(start)
            .ok_or_else(|| io::Error::other("missing program"))?;
        let mut command = Command::new(program);
        command.args(&args[start + 1..]);
        if let Some(input) = input {
            command.stdin(Stdio::from(input));
        }
        return Err(command.exec());
    }
    let limit: usize = args.get(1).and_then(|s| s.parse().ok()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected byte limit and output path",
        )
    })?;
    let path = Path::new(
        args.get(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing output path"))?,
    );
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing output name"))?;
    // Relative control files still work when cancellation renames the directory.
    std::env::set_current_dir(
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    let mut output = OpenOptions::new().create(true).append(true).open(name)?;
    let ack = format!("{}.drained", name.to_string_lossy());
    // This process owns stdin, which is the run's FIFO.
    let mut input = unsafe { std::fs::File::from_raw_fd(0) };
    let fd = input.as_raw_fd();
    let flags = unsafe { fcntl(fd, 3) }; // F_GETFL
    if flags < 0 || unsafe { fcntl(fd, 4, flags | NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut kept = 0;
    let mut bytes = [0u8; 8192];
    loop {
        match input.read(&mut bytes) {
            Ok(0) => break,
            Ok(read) => {
                let take = read.min(limit - kept);
                output.write_all(&bytes[..take])?;
                kept += take;
                if kept == limit {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                // The command exited before drain was created. An empty FIFO
                // now means all of its queued output has reached the file.
                if Path::new("drain").exists() {
                    break;
                }
                let mut descriptor = PollFd {
                    fd,
                    events: 1,
                    returned: 0,
                };
                if unsafe { poll(&mut descriptor, 1, 10) } < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::Interrupted {
                        return Err(error);
                    }
                }
            }
            Err(error) => return Err(error),
        }
    }
    fs::write(ack, [])?;
    if unsafe { fcntl(fd, 4, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Keep inherited writers healthy after capture is complete.
    io::copy(&mut input, &mut io::sink())?;
    Ok(())
}
