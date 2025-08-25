#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "windows", path = "windows.rs")]
#[cfg_attr(not(any(target_os = "windows", target_os = "linux")), path = "dummy.rs")]
mod internal;
pub use internal::*;
