//! macOS OS primitives the forwarding engine calls: a utun device, the routing
//! socket, and the machine's own resolver/egress answers.
//!
//! Each module is a thin wrapper over one kernel interface (`PF_SYSTEM`,
//! `PF_ROUTE`, `getifaddrs`, `scutil --dns`) and every privileged operation
//! returns `io::Result`. Nothing here decides policy: no capture set, no
//! takeover, no resolver of our own.
//!
//! The crate compiles to nothing on other platforms so the workspace still
//! builds on Windows.

#![cfg(target_os = "macos")]

pub mod dns;
pub mod route;
pub mod tun;
