//! Platform-neutral proxy core shared by the Linux `LD_PRELOAD` library and
//! the Windows injectable DLL.
//!
//! Socket I/O, hook installation, and process injection stay in the platform
//! crates. This crate owns configuration, the FakeIP ring, routing decisions,
//! and the SOCKS5 / HTTP CONNECT byte codecs.

pub mod backoff;
pub mod chromium;
pub mod config;
pub mod fakeip;
pub mod load_status;
pub mod process;
pub mod proto;
pub mod routing;

pub use backoff::{global_udp_backoff, UdpAssociateBackoff};
pub use chromium::{compute_chromium_proxy_args, has_existing_proxy_switch, ChromiumProxyArgs};
pub use config::AppConfig;
pub use load_status::{write_load_status, LoadStatus, LOAD_STATUS_FILE_NAME};
pub use routing::{Action, DecideOpts, Endpoint, Family, Proto};
