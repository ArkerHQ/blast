//! Runs inside a VM under mediated egress, where `SmolVM` gives the VM no
//! port forwarder, so that BLAST reaches the VM's ports as `SmolVM`'s own
//! forwarder would. Each connection names a guest port on one line. The relay
//! connects to that port on the VM's loopback, 127.0.0.1 then [::1], answers
//! `ok` and relays both ways, or answers `refused` when nothing listens there.
//! A `ping` line is answered `pong`.
//!
//! `blast-relay --detach <port file>` prints the port of the relay running in
//! the VM, starting one first if none answers. Built with std alone and linked
//! statically, so it runs on any image of the host's architecture.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match (args.get(1).map(String::as_str), args.get(2)) {
        (Some("--detach"), Some(port_file)) => detach(port_file),
        (Some("--serve"), Some(port_file)) => serve(port_file),
        _ => {
            eprintln!("usage: blast-relay --detach <port file>");
            std::process::exit(2);
        }
    }
}

/// Prints the port of the relay running in this VM, starting one in its own
/// process group first if none answers on the port `port_file` holds.
fn detach(port_file: &str) {
    if let Some(port) = running(port_file) {
        println!("{port}");
        return;
    }
    let _ = std::fs::remove_file(port_file);
    let exe = std::env::current_exe().expect("the relay's own path");
    Command::new(exe)
        .args(["--serve", port_file])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("start the relay");
    for _ in 0..200 {
        if let Some(port) = running(port_file) {
            println!("{port}");
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    eprintln!("the relay did not start");
    std::process::exit(1);
}

/// The port in `port_file`, if a relay answers a ping there.
fn running(port_file: &str) -> Option<u16> {
    let port: u16 = std::fs::read_to_string(port_file)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let mut stream =
        TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), Duration::from_secs(1))
            .ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    stream.write_all(b"ping\n").ok()?;
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).ok()?;
    (&reply == b"pong\n").then_some(port)
}

/// Listens on every address on a port of the system's choosing, written to
/// `port_file` once it listens, and relays each connection on a thread. Of
/// relays started at once, the first to write `port_file` serves and the
/// others end.
fn serve(port_file: &str) {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("listen");
    let port = listener.local_addr().expect("the listening address").port();
    let partial = format!("{port_file}.{}.partial", std::process::id());
    std::fs::write(&partial, port.to_string()).expect("write the port");
    let published = std::fs::hard_link(&partial, port_file);
    let _ = std::fs::remove_file(&partial);
    match published {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return,
        Err(error) => panic!("write the port file: {error}"),
    }
    for caller in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let _ = relay(caller);
        });
    }
}

fn relay(caller: TcpStream) -> std::io::Result<()> {
    let mut reader = BufReader::new(caller.try_clone()?);
    let mut line = String::new();
    (&mut reader).take(16).read_line(&mut line)?;
    let mut to_caller = caller;
    let line = line.trim();
    if line == "ping" {
        return to_caller.write_all(b"pong\n");
    }
    let Ok(port) = line.parse::<u16>() else {
        return Ok(());
    };
    let loopback = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    let Some(guest) = loopback
        .into_iter()
        .find_map(|ip| TcpStream::connect((ip, port)).ok())
    else {
        return to_caller.write_all(b"refused\n");
    };
    to_caller.write_all(b"ok\n")?;
    let mut to_guest = guest.try_clone()?;
    to_guest.write_all(reader.buffer())?;
    let mut from_caller = reader.into_inner();
    let upstream = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_caller, &mut to_guest);
        let _ = to_guest.shutdown(Shutdown::Write);
    });
    let mut from_guest = guest;
    let _ = std::io::copy(&mut from_guest, &mut to_caller);
    // The guest is done answering: end the caller's side too, so the thread
    // copying the other way ends with it.
    let _ = to_caller.shutdown(Shutdown::Both);
    let _ = upstream.join();
    Ok(())
}
