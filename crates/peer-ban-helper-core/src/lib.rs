//! `peer-ban-helper-core`: the core library for `peer-ban-helper`.

pub(crate) mod client;

pub use self::client::{ClientInfo, KNOWN_CLIENTS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Verdict.
pub enum Verdict {
    /// The peer which make use of specific client / is from specific IP address
    /// should be allowed.
    Allowed = 1,

    /// The peer which make use of specific client / is from specific IP address
    /// should be disallowed.
    Disallowed,
}
