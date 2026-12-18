//! The request to stop a node process, as each platform delivers it.
//!
//! On Unix that is `SIGTERM` or `SIGINT`. On Windows it is Ctrl+C, which a
//! console delivers to the processes attached to it, or Ctrl+Break, which a
//! supervisor can address to one process: a process it started as the leader
//! of its own process group, where Ctrl+C is disabled.

/// A request that arrives after [`listen`] returned is held until
/// [`StopRequest::received`] is awaited.
pub struct StopRequest {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(windows)]
    interrupt: tokio::signal::windows::CtrlC,
    #[cfg(windows)]
    ctrl_break: tokio::signal::windows::CtrlBreak,
}

/// Start listening. An error means the platform refused the listener.
#[cfg(unix)]
pub fn listen() -> std::io::Result<StopRequest> {
    use tokio::signal::unix::{signal, SignalKind};
    Ok(StopRequest {
        terminate: signal(SignalKind::terminate())?,
        interrupt: signal(SignalKind::interrupt())?,
    })
}

#[cfg(windows)]
pub fn listen() -> std::io::Result<StopRequest> {
    use tokio::signal::windows::{ctrl_break, ctrl_c};
    Ok(StopRequest {
        interrupt: ctrl_c()?,
        ctrl_break: ctrl_break()?,
    })
}

impl StopRequest {
    /// Wait for the request and name what arrived.
    #[cfg(unix)]
    pub async fn received(mut self) -> &'static str {
        tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        }
    }

    #[cfg(windows)]
    pub async fn received(mut self) -> &'static str {
        tokio::select! {
            _ = self.interrupt.recv() => "Ctrl+C",
            _ = self.ctrl_break.recv() => "Ctrl+Break",
        }
    }
}
