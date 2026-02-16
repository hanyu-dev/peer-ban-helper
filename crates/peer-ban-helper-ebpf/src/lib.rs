//! `peer-ban-helper`: the eBPF userspace library.

pub mod bpf;

use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd};
use std::panic::UnwindSafe;
use std::{fmt, fs, io, ptr};

use anyhow::{Context, Result, bail};
use libbpf_rs::skel::{OpenSkel as _, SkelBuilder as _};
use libbpf_rs::{
    ErrorKind, MapCore, MapFlags, MapHandle, MapMut, MapType, ProgramMut, Xdp, XdpFlags,
};
use peer_ban_helper_core::{ClientInfo, KNOWN_CLIENTS, Verdict};

use self::bpf::types::{
    ipset_filter_inner_map_key as ipset_filter_inner_map_key_t,
    ipset_filter_inner_map_value as ipset_filter_inner_map_value_t,
    peer_id_filter_map_key as peer_id_filter_map_key_t,
    peer_id_filter_map_value as peer_id_filter_map_value_t,
};
use self::bpf::{
    FilterMaps, FilterProgs, FilterSkel, FilterSkelBuilder, MAX_CIDR_LPM_TRIE_ENTRIES,
    MAX_IPSET_FILTER_MAP_ENTRIES, PEER_CLIENT_NAME_MAX_LENGTH, PEER_ID_PREFIX_MAX_LENGTH, as_bytes,
};

/// The directory for pinned maps.
pub const PINNED_MAP_DIR: &str = "/sys/fs/bpf/peer-ban-helper/";

/// The default pinned path for "ipset_filter_map".
pub const DEFAULT_PINNED_IPSET_FILTER_MAP_PATH: &str =
    constcat::concat!(PINNED_MAP_DIR, "ipset_filter_map");

/// The pinned path for "peer_id_filter_map".
pub const DEFAULT_PINNED_PEER_ID_FILTER_MAP_PATH: &str =
    constcat::concat!(PINNED_MAP_DIR, "peer_id_filter_map");

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    /// Flags to configure the `XDP` operations.
    pub struct XdpAttachFlags: u32 {
        /// No flags.
        const NONE              = 0;
        /// See [`libbpf_sys::XDP_FLAGS_UPDATE_IF_NOEXIST`].
        const UPDATE_IF_NOEXIST = libbpf_sys::XDP_FLAGS_UPDATE_IF_NOEXIST;
        /// See [`libbpf_sys::XDP_FLAGS_SKB_MODE`].
        const SKB_MODE          = libbpf_sys::XDP_FLAGS_SKB_MODE;
        /// See [`libbpf_sys::XDP_FLAGS_DRV_MODE`].
        const DRV_MODE          = libbpf_sys::XDP_FLAGS_DRV_MODE;
        /// See [`libbpf_sys::XDP_FLAGS_HW_MODE`].
        const HW_MODE           = libbpf_sys::XDP_FLAGS_HW_MODE;
        /// See [`libbpf_sys::XDP_FLAGS_REPLACE`].
        const REPLACE           = libbpf_sys::XDP_FLAGS_REPLACE;
        /// See [`libbpf_sys::XDP_FLAGS_MODES`].
        const MODES             = libbpf_sys::XDP_FLAGS_MODES;
        /// See [`libbpf_sys::XDP_FLAGS_MASK`].
        const MASK              = libbpf_sys::XDP_FLAGS_MASK;
    }
}

impl From<XdpAttachFlags> for XdpFlags {
    fn from(value: XdpAttachFlags) -> Self {
        Self::from_bits_truncate(value.bits())
    }
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "bin", derive(clap::Args))]
/// See below.
pub struct ArgsCache {
    #[cfg_attr(feature = "bin", clap(long, default_value_t = 32))]
    /// The prefix length we use when caching verdicts.
    ///
    /// By default, we use `/32` for IPv4.
    pub verdict_cache_ipv4_prefixlen: u8,

    #[cfg_attr(feature = "bin", clap(long, default_value_t = 64))]
    /// The prefix length we use when caching verdicts.
    ///
    /// By default, we use `/64` for IPv6.
    pub verdict_cache_ipv6_prefixlen: u8,

    #[cfg_attr(feature = "bin", clap(long, default_value_t = 30 * 60))]
    /// The TTL for cached verdicts.
    ///
    /// Set to 0 to cache verdicts permanently until the next update (not
    /// recommended).
    ///
    /// By default, the TTL is 30 minutes for IPv4.
    pub verdict_cache_ttl_ipv4: u64,

    #[cfg_attr(feature = "bin", clap(long, default_value_t = 24 * 60 * 60))]
    /// The TTL for cached verdicts.
    ///
    /// Set to 0 to cache verdicts permanently until the next update (not
    /// recommended).
    ///
    /// By default, the TTL is 24 hours for IPv6.
    pub verdict_cache_ttl_ipv6: u64,
}

impl Default for ArgsCache {
    fn default() -> Self {
        Self {
            verdict_cache_ipv4_prefixlen: 32,
            verdict_cache_ipv6_prefixlen: 64,
            verdict_cache_ttl_ipv4: 30 * 60,
            verdict_cache_ttl_ipv6: 24 * 60 * 60,
        }
    }
}

impl ArgsCache {
    /// Validates the arguments.
    fn validate(&self) -> Result<()> {
        if self.verdict_cache_ipv4_prefixlen > 32 {
            bail!("invalid argument: verdict_cache_ipv4_prefixlen should be no more than 32");
        }

        if self.verdict_cache_ipv6_prefixlen > 128 {
            bail!("invalid argument: verdict_cache_ipv6_prefixlen should be no more than 128");
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "bin", derive(clap::Args))]
/// See below.
pub struct ArgsTarget {
    #[cfg_attr(feature = "bin", clap(long, default_value = "6881"))]
    /// The target BitTorrent port range lower bound (inclusive).
    ///
    /// Default: 6881.
    pub bittorrent_port_range_l: u16,

    #[cfg_attr(feature = "bin", clap(long, default_value = "6889"))]
    /// The target BitTorrent port range upper bound (inclusive).
    ///
    /// Default: 6889.
    pub bittorrent_port_range_h: u16,
}

impl Default for ArgsTarget {
    fn default() -> Self {
        Self {
            bittorrent_port_range_l: 6881,
            bittorrent_port_range_h: 6889,
        }
    }
}

impl ArgsTarget {
    fn validate(&self) -> Result<()> {
        if self.bittorrent_port_range_l > self.bittorrent_port_range_h {
            bail!(
                "invalid argument: 'bittorrent_port_range_l' should be no more than \
                 'bittorrent_port_range_h'"
            );
        }

        Ok(())
    }
}

pub struct FilterArgs<'a> {
    /// Whether to perform a fresh startup by removing existing pinned maps.
    pub fresh: bool,

    /// Logging level for eBPF program (kernel side).
    ///
    /// Default: `INFO`.
    pub logging: log::Level,

    /// See [`ArgsTarget`].
    pub target: ArgsTarget,

    /// See [`ArgsCache`].
    pub cache: ArgsCache,

    /// Flags when attaching XDP program.
    ///
    /// Default: use native XDP (DRV mode), and replace existing XDP program.
    pub xdp_flags: XdpAttachFlags,

    /// The known clients' info to be inserted into "peer_id_filter_map".
    ///
    /// Default: [`KNOWN_CLIENTS`]
    pub known_clients: &'a [ClientInfo],
}

impl Default for FilterArgs<'_> {
    fn default() -> Self {
        Self {
            #[cfg(debug_assertions)]
            fresh: true,
            #[cfg(not(debug_assertions))]
            fresh: false,
            #[cfg(debug_assertions)]
            logging: log::Level::Debug,
            #[cfg(not(debug_assertions))]
            logging: log::Level::Info,
            target: ArgsTarget::default(),
            cache: ArgsCache::default(),
            xdp_flags: XdpAttachFlags::DRV_MODE | XdpAttachFlags::REPLACE,
            known_clients: KNOWN_CLIENTS,
        }
    }
}

/// Singleton for managing the loaded BPF object and attached BPF progs.
pub struct Filter {
    /// The map for managing ipset filters.
    pub ipset_filter_map: IpsetFilterMap<MapMut<'static>>,

    #[allow(dead_code)]
    /// The map for managing peer ID filters.
    peer_id_filter_map: PeerIdFilterMap<MapMut<'static>>,

    /// The XDP program for filtering packets.
    xdp_func_main: ProgramMut<'static>,

    /// The ifindexes we attached the XDP program to.
    interfaces: Vec<u32>,
}

impl Filter {
    #[fastrace::trace]
    /// Attaches BPF progs to the given interfaces with the given arguments.
    pub fn attach<I, S>(interfaces: I, args: FilterArgs<'_>) -> Result<Self>
    where
        I: IntoIterator<Item = S> + UnwindSafe,
        S: AsRef<str>,
    {
        std::panic::catch_unwind(|| Self::attach_impl(interfaces, args))
            .map_err(|e| anyhow::anyhow!("unexpected: panic: {e:?}"))
            .and_then(|res| res)
    }

    fn attach_impl<I, S>(interfaces: I, args: FilterArgs<'_>) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        args.target.validate()?;
        args.cache.validate()?;

        // === Phase 0: prepare ===

        let mut object = FilterSkelBuilder::default();

        object
            .obj_builder
            .pin_root_path(PINNED_MAP_DIR)
            .context("unexpected: failed to set pin root path")?;

        // === Phase 1: open and do pre-load modifications ===

        // ! Here we leak 8 bytes of memory and extend the lifetime to 'static.
        // ! This is required and acceptable, since we don't implement something like
        // ! reloading and will not leak more.
        let mut object = object
            .open(Box::leak(Box::new(MaybeUninit::uninit())))
            .context("unexpected: failed to open BPF skeleton")?;

        {
            let rodata = object
                .maps
                .rodata_data
                .as_deref_mut()
                .context("unexpected: invariant violated: `rodata` should be memory mapped")?;

            // Set logging level in BPF program.
            rodata.DEFAULT_BPF_LOG_LEVEL = args.logging.into();

            // Set target BitTorrent port range in BPF program.
            rodata.BITTORRENT_PORT_RANGE_L = args.target.bittorrent_port_range_l;
            rodata.BITTORRENT_PORT_RANGE_H = args.target.bittorrent_port_range_h;

            // Set verdict cache related parameters in BPF program.
            rodata.VERDICT_CACHE_IPV4_PREFIXLEN = args.cache.verdict_cache_ipv4_prefixlen;
            rodata.VERDICT_CACHE_IPV6_PREFIXLEN = args.cache.verdict_cache_ipv6_prefixlen;
            rodata.VERDICT_CACHE_TTL_IPV4 = args.cache.verdict_cache_ttl_ipv4;
            rodata.VERDICT_CACHE_TTL_IPV6 = args.cache.verdict_cache_ttl_ipv6;

            // Set default verdict for unknown peers in BPF program.
            rodata.VERDICT_FOR_UNKNOWN_PEER_ID = Verdict::Disallowed.into();
        }

        // Reuse pinned map or cleanup.
        if args.fresh {
            match fs::remove_file(DEFAULT_PINNED_IPSET_FILTER_MAP_PATH) {
                Ok(()) => {
                    log::info!("The pinned 'ipset_filter_map' is removed.");
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    log::debug!("No pinned 'ipset_filter_map'");
                }
                Err(e) => {
                    return Err(e).context(concat!(
                        "fatal: failed to remove the pinned 'ipset_filter_map'"
                    ));
                }
            };
        } else {
            match object
                .maps
                .ipset_filter_map
                .reuse_pinned_map(DEFAULT_PINNED_IPSET_FILTER_MAP_PATH)
            {
                Ok(()) => {
                    log::debug!("The pinned 'ipset_filter_map' is reused.");
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    log::debug!("No pinned 'ipset_filter_map'");
                }
                Err(e) => {
                    return Err(e).context(concat!(
                        "fatal: failed to reuse the pinned 'ipset_filter_map'"
                    ));
                }
            };
        }

        // === Phase 2: load the eBPF object into kernel ===

        let object = object
            .load()
            .context("fatal: failed to load eBPF object into kernel")?;

        let FilterSkel {
            maps:
                FilterMaps {
                    ipset_filter_map,
                    bpf_log_message_rb,
                    peer_id_filter_map,
                    ..
                },
            progs: FilterProgs { xdp_func_main, .. },
            links: _,
            ..
        } = object;

        let mut peer_id_filter_map = PeerIdFilterMap(peer_id_filter_map);

        // Inserts known clients into "peer_id_filter_map".
        peer_id_filter_map
            .set(args.known_clients.iter().map(|info| {
                let &ClientInfo {
                    prefix,
                    name,
                    verdict,
                } = info;

                (
                    PeerIdFilterMapKey::new(prefix),
                    PeerIdFilterMapValue::new(name, verdict),
                )
            }))
            .context("fatal: cannot set peer id filter map")?;

        // === Phase 3: attach eBPF progs to hook points ===

        let interfaces = interfaces
            .into_iter()
            .map(|ifname| {
                let ifname = ifname.as_ref();
                nix::net::if_::if_nametoindex(ifname).inspect_err(|e| {
                    log::error!("ignore invalid interface name: {ifname}: {e}");
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .context("fatal: invalid interface name")?;

        {
            let xdp_func_main = Xdp::new(xdp_func_main.as_fd());

            for ifindex in &interfaces {
                xdp_func_main
                    .attach(*ifindex as i32, args.xdp_flags.into())
                    .with_context(|| format!("fatal: attach XDP program to interface {ifindex}"))?;
            }
        }

        // Prepare logger.
        ebpf_logger::print_to_log(bpf_log_message_rb)
            .context("fatal: failed to setup log callback")?;

        Ok(Self {
            ipset_filter_map: IpsetFilterMap(ipset_filter_map),
            peer_id_filter_map,
            xdp_func_main,
            interfaces,
        })
    }
}

impl Drop for Filter {
    fn drop(&mut self) {
        log::info!("Detaching XDP programs...");

        let prog = Xdp::new(self.xdp_func_main.as_fd());

        for ifindex in &self.interfaces {
            match prog.detach(*ifindex as i32, XdpFlags::empty()) {
                Ok(()) => {
                    log::info!("Detached XDP program from interface {ifindex}");
                }
                Err(e) => {
                    log::error!("Failed to detach XDP program from interface {ifindex}: {e}");
                }
            }
        }

        log::info!("All XDP programs were detached.");
    }
}

/// Trait for types that can represent a CIDR.
pub trait CidrT {
    /// Extract the CIDR's start IP address and prefix length.
    fn extract(&self) -> (IpAddr, u8);
}

impl CidrT for (IpAddr, u8) {
    fn extract(&self) -> (IpAddr, u8) {
        *self
    }
}

/// Wrapper struct for managing a loaded / pinned "ipset_filter_map".
pub struct IpsetFilterMap<I: MapCore = MapHandle>(I);

impl IpsetFilterMap {
    /// Load the pinned "ipset_filter_map".
    ///
    /// If `path` is `None`, the default pinned path will be used, see
    /// [`DEFAULT_PINNED_IPSET_FILTER_MAP_PATH`].
    pub fn load(path: Option<&str>) -> Result<Option<Self>> {
        let path = path.unwrap_or(DEFAULT_PINNED_IPSET_FILTER_MAP_PATH);

        match MapHandle::from_pinned_path(path) {
            Ok(inner) => {
                log::info!("Successfully loaded pinned 'ipset_filter_map' at '{path}'");
                Ok(Some(Self(inner)))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                log::error!("The pinned 'ipset_filter_map' is not found at path '{path}'");
                Ok(None)
            }
            Err(e) => {
                log::error!("Failed to load pinned 'ipset_filter_map' at path '{path}': {e}");
                Err(e).context("fatal: load pinned map error")
            }
        }
    }
}

impl<I: MapCore> IpsetFilterMap<I> {
    /// Updates the map with a list of ipsets (key) and their corresponding
    /// verdicts (value).
    ///
    /// It should be noted that there's a limit on the number of entries in the
    /// map, see [`MAX_IPSET_FILTER_MAP_ENTRIES`].
    pub fn update<V, S, C>(&self, entries: V) -> Result<()>
    where
        V: IntoIterator<Item = (S, Verdict)>,
        S: IntoIterator<Item = C>,
        C: CidrT,
    {
        let opts = libbpf_sys::bpf_map_create_opts {
            sz: size_of::<libbpf_sys::bpf_map_create_opts>() as libbpf_sys::size_t,
            ..Default::default()
        };

        // The first entry (idx=0) is reserved and managed by eBPF programme kernel
        // side.
        let mut idx = 1u32;

        let mut entries = entries.into_iter();

        while let Some((ipset, verdict)) = entries.next()
            && idx < MAX_IPSET_FILTER_MAP_ENTRIES
        {
            log::debug!("Preparing 'ipset_filter_inner_map' at idx={idx}, verdict={verdict:?}");

            let map = MapHandle::create(
                MapType::LpmTrie,
                Some("ipset_filter_inner_map"),
                size_of::<ipset_filter_inner_map_key_t>() as u32,
                size_of::<ipset_filter_inner_map_value_t>() as u32,
                MAX_CIDR_LPM_TRIE_ENTRIES,
                &opts,
            )
            .context("unexpected: failed to create 'ipset_filter_inner_map'")?;

            {
                let value = ipset_filter_inner_map_value_t {
                    verdict: verdict.into(),
                    ..Default::default()
                };

                for cidr in ipset {
                    let key = match cidr.extract() {
                        (IpAddr::V4(addr), prefixlen) if prefixlen <= 32 => {
                            ipset_filter_inner_map_key_t {
                                prefixlen: prefixlen as u32 + 96,
                                addr: addr.to_ipv6_mapped().octets(),
                            }
                        }
                        (IpAddr::V6(addr), prefixlen) if prefixlen <= 128 => {
                            ipset_filter_inner_map_key_t {
                                prefixlen: prefixlen as u32,
                                addr: addr.octets(),
                            }
                        }
                        _ => {
                            bail!("invalid input: prefix length out of range");
                        }
                    };

                    map.update(as_bytes(&key), as_bytes(&value), MapFlags::ANY)
                        .context("unexpected: failed to update 'ipset_filter_inner_map'")?;
                }
            }

            self.0
                .update(
                    idx.to_ne_bytes().as_slice(),
                    map.as_fd().as_raw_fd().to_ne_bytes().as_slice(),
                    MapFlags::ANY,
                )
                .context("unexpected: failed to update 'ipset_filter_map'")?;

            idx += 1;
        }

        if entries.next().is_some() {
            log::warn!(
                "Too many entries: some are ignored since they exceed the limit of {max} rulesets",
                max = MAX_IPSET_FILTER_MAP_ENTRIES - 1
            );
        }

        // Remove trailing entries with index greater than `idx`.
        {
            let mut idx = idx;
            while idx < MAX_IPSET_FILTER_MAP_ENTRIES {
                match self.0.delete(idx.to_be_bytes().as_slice()) {
                    Ok(()) => {
                        log::debug!("deleted trailing entry at idx={idx}");
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        log::debug!("no more trailing entry after idx={idx}");
                        break;
                    }
                    Err(e) => {
                        log::error!("unexpected: failed to delete trailing entry at {idx}: {e}");
                    }
                }

                idx += 1;
            }
        }

        log::info!("'ipset_filter_map' is successfully updated, now with {idx} maps");

        Ok(())
    }
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
/// Wrapper struct over [`peer_id_filter_map_key`].
pub struct PeerIdFilterMapKey {
    inner: peer_id_filter_map_key_t,
}

impl fmt::Display for PeerIdFilterMapKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        String::from_utf8_lossy(&self.inner.prefix[..self.inner.len as usize]).fmt(f)
    }
}

impl PeerIdFilterMapKey {
    #[inline]
    /// Creates a new [`PeerIdFilterMapKey`] with the given prefix of `peer_id`
    /// that represents a client type.
    pub const fn new(prefix: &str) -> Self {
        assert!(
            prefix.is_ascii() && prefix.len() <= PEER_ID_PREFIX_MAX_LENGTH,
            "invalid input: prefix should be an ASCII string with length no more than \
             'PEER_ID_PREFIX_MAX_LENGTH'"
        );

        let mut buf = [0u8; PEER_ID_PREFIX_MAX_LENGTH];

        unsafe {
            // SAFETY: We have asserted that `prefix` is ASCII and its length is no more
            // than `PEER_ID_PREFIX_MAX_LENGTH`, so it's safe to copy the bytes
            // of `prefix` into `buf`.
            ptr::copy_nonoverlapping(prefix.as_ptr(), buf.as_mut_ptr(), prefix.len());
        }

        Self {
            inner: peer_id_filter_map_key_t {
                len: prefix.len() as u32 * 8,
                prefix: buf,
            },
        }
    }
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
/// Wrapper struct over "peer_id_filter_map_value".
pub struct PeerIdFilterMapValue {
    inner: peer_id_filter_map_value_t,
}

impl PeerIdFilterMapValue {
    #[inline]
    /// Creates a new [`PeerIdFilterMapValue`] with the given client name and
    /// verdict.
    pub fn new(name: &str, verdict: Verdict) -> Self {
        assert!(
            name.is_ascii() && name.len() <= PEER_CLIENT_NAME_MAX_LENGTH,
            "invalid input: name should be an ASCII string with length no more than \
             'PEER_CLIENT_NAME_MAX_LENGTH'"
        );

        let mut buf = [0i8; PEER_CLIENT_NAME_MAX_LENGTH + 1];

        unsafe {
            // SAFETY: We have asserted that `name` is ASCII and its length is no more than
            // `PEER_CLIENT_NAME_MAX_LENGTH`, so it's safe to copy the bytes of `name` into
            // `buf` and treat `buf` as a null-terminated C string.
            ptr::copy_nonoverlapping(name.as_ptr().cast(), buf.as_mut_ptr(), name.len());
        }

        Self {
            inner: peer_id_filter_map_value_t {
                name: buf,
                verdict: verdict.into(),
            },
        }
    }
}

struct PeerIdFilterMap<I: MapCore = MapHandle>(I);

impl<I: MapCore> PeerIdFilterMap<I> {
    /// Updates the map with the given list of key-value pairs.
    ///
    /// Generally it's not recommended to call this method more than once.
    fn set<V>(&mut self, items: V) -> Result<()>
    where
        V: IntoIterator<Item = (PeerIdFilterMapKey, PeerIdFilterMapValue)>,
    {
        for (key, value) in items {
            self.0
                .update(as_bytes(&key), as_bytes(&value), MapFlags::ANY)
                .context("unexpected: failed to update 'peer_id_filter_map'")?;
        }

        Ok(())
    }
}
