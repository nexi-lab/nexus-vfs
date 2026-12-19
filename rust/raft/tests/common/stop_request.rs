//! The sending side of `nexus_raft::stop_request`: start a node process so
//! that it can be asked to stop, ask it, and wait for it to finish.
//!
//! Included with `#[path]` by the harnesses that run node processes.

#![allow(dead_code)] // each harness uses a different subset

use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

/// Windows delivers Ctrl+Break to one process group, so a process that is to
/// be asked alone is started as the leader of its own group.
pub fn own_process_group(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(unix)]
    let _ = command;
}

/// Ask `child` to stop and wait up to `budget` for it to exit. `None` means
/// it still runs. The wait yields to the caller's runtime: a process that is
/// shutting down may be waiting for connections the caller's own tasks hold.
pub async fn stop(child: &mut Child, budget: Duration) -> Option<ExitStatus> {
    send(child).unwrap_or_else(|error| panic!("ask process {} to stop: {error}", child.id()));
    let asked = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait for the process") {
            return Some(status);
        }
        if asked.elapsed() >= budget {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `SIGTERM` to the process.
#[cfg(unix)]
fn send(child: &Child) -> std::io::Result<()> {
    use std::os::raw::c_int;
    extern "C" {
        fn kill(pid: c_int, signal: c_int) -> c_int;
    }
    const SIGTERM: c_int = 15;
    // SAFETY: `kill` takes two integers. The caller owns `child` and has not
    // reaped it, so the id still names that process.
    match unsafe { kill(child.id() as c_int, SIGTERM) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Ctrl+Break to the group the process leads (see [`own_process_group`]).
#[cfg(windows)]
fn send(child: &Child) -> std::io::Result<()> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GenerateConsoleCtrlEvent(event: u32, process_group: u32) -> i32;
    }
    const CTRL_BREAK_EVENT: u32 = 1;
    // SAFETY: the call takes two integers and reports failure in its result.
    match unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) } {
        0 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    }
}
