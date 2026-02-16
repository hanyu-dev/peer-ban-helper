//! Glue codes.

include!(concat!(env!("OUT_DIR"), "/filter.skel.rs"));

use std::slice;

use peer_ban_helper_core::Verdict;

use self::types::{bpf_log_level as bpf_log_level_t, peer_verdict as peer_verdict_t};

// The following constants should be consistent with the ones defined in BPF
// program.

/// The maximum number of entries in the inner LPM trie map for CIDR
/// matching.
pub const MAX_CIDR_LPM_TRIE_ENTRIES: u32 = 16777216;

/// The maximum number of entries in "ipset_filter_map".
///
/// Since the first entry (idx=0) is reserved and managed by eBPF programme
/// kernel side, the max number of rulesets we can insert is actually
/// one less than this value.
pub const MAX_IPSET_FILTER_MAP_ENTRIES: u32 = 32;

/// Currently, 8 bytes is enough for judging the peer's client type.
pub const PEER_ID_PREFIX_MAX_LENGTH: usize = 8;

/// The max length of client name string (exclusive of the null
/// terminator).
pub const PEER_CLIENT_NAME_MAX_LENGTH: usize = 62;

impl From<Verdict> for peer_verdict_t {
    fn from(value: Verdict) -> Self {
        match value {
            Verdict::Allowed => peer_verdict_t::PEER_VERDICT_ALLOWED,
            Verdict::Disallowed => peer_verdict_t::PEER_VERDICT_DISALLOWED,
        }
    }
}

impl From<log::Level> for bpf_log_level_t {
    fn from(value: log::Level) -> Self {
        match value {
            log::Level::Error => bpf_log_level_t::BPF_LOG_LEVEL_ERROR,
            log::Level::Warn => bpf_log_level_t::BPF_LOG_LEVEL_WARN,
            log::Level::Info => bpf_log_level_t::BPF_LOG_LEVEL_INFO,
            log::Level::Debug => bpf_log_level_t::BPF_LOG_LEVEL_DEBUG,
            log::Level::Trace => bpf_log_level_t::BPF_LOG_LEVEL_TRACE,
        }
    }
}

impl From<bpf_log_level_t> for log::Level {
    fn from(value: bpf_log_level_t) -> Self {
        match value {
            bpf_log_level_t::BPF_LOG_LEVEL_ERROR => log::Level::Error,
            bpf_log_level_t::BPF_LOG_LEVEL_WARN => log::Level::Warn,
            bpf_log_level_t::BPF_LOG_LEVEL_INFO => log::Level::Info,
            bpf_log_level_t::BPF_LOG_LEVEL_DEBUG => log::Level::Debug,
            bpf_log_level_t::BPF_LOG_LEVEL_TRACE => log::Level::Trace,
            _ => log::Level::Info, // default to INFO for unknown levels
        }
    }
}

const _: () = {
    // Sanity check.
    assert!(size_of::<bpf_log_level_t>() == size_of::<u8>());
    assert!(align_of::<bpf_log_level_t>() == align_of::<u8>());
    assert!(size_of::<bpf_log_level_t>() == size_of::<ebpf_logger::bpf_log_level_t>());
    assert!(align_of::<bpf_log_level_t>() == align_of::<ebpf_logger::bpf_log_level_t>());
    assert!(
        bpf_log_level_t::BPF_LOG_LEVEL_TRACE.0
            == ebpf_logger::bpf_log_level_t::BPF_LOG_LEVEL_TRACE.0
    );
};

#[inline(always)]
/// Interpret C struct as bytes.
pub(crate) const fn as_bytes<T>(data: &T) -> &[u8]
where
    T: ?Sized,
{
    #[allow(
        unsafe_code,
        reason = "The caller guarantees that `data` has no padding bytes and is properly aligned."
    )]
    unsafe {
        slice::from_raw_parts(data as *const T as *const u8, size_of_val(data))
    }
}
