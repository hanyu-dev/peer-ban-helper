// Copyright (C) 2026 Hantong Chen <>
//
// SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR Apache-2.0

#ifndef FILTER_H
#define FILTER_H

#include "common.h"
#include "parser/bittorrent.h"
#include "parser/ethernet.h"
#include "parser/ip.h"
#include "parser/tcp.h"
#include "parser/udp.h"
#include "parser/utp.h"
#include "util/hex.h"

// ===

/// @brief Verdict for whether a peer should be banned or not.
enum peer_verdict : __u8 {
    PEER_VERDICT_UNDEFINED = 0,
    PEER_VERDICT_ALLOWED,
    PEER_VERDICT_DISALLOWED,
};

// ===

/// @brief The maximum number of entries in "ipset_filter_map".
#define CONFIG_MAX_IPSET_FILTER_MAP_ENTRIES 32

/// @brief The maximum number of entries in each LPM trie map for CIDR matching.
#define CONFIG_MAX_CIDR_LPM_TRIE_ENTRIES 16777216

/// @brief Currently, 8 bytes is enough for judging the peer's client type.
#define CONFIG_PEER_ID_PREFIX_MAX_LENGTH 8

/// @brief The max length of client name string (exclusive of the null
/// terminator).
#define CONFIG_PEER_CLIENT_NAME_MAX_LENGTH 62

/// @brief The maximum number of entries in each LPM trie map for peer_id
/// matching.
#define CONFIG_MAX_PEER_ID_LPM_TRIE_ENTRIES 256

#ifndef CONFIG_DEFAULT_BITTORRENT_PORT_RANGE_L
#define CONFIG_DEFAULT_BITTORRENT_PORT_RANGE_L 6881
#endif

/// @brief BitTorrent protocol port lower bound (default to 6881).
const volatile __u16 BITTORRENT_PORT_RANGE_L =
    CONFIG_DEFAULT_BITTORRENT_PORT_RANGE_L;

#ifndef CONFIG_DEFAULT_BITTORRENT_PORT_RANGE_H
#define CONFIG_DEFAULT_BITTORRENT_PORT_RANGE_H 6889
#endif

/// @brief BitTorrent protocol port upper bound (default to 6889).
const volatile __u16 BITTORRENT_PORT_RANGE_H =
    CONFIG_DEFAULT_BITTORRENT_PORT_RANGE_H;

#ifndef CONFIG_DEFAULT_VERDICT_CACHE_IPV4_PREFIXLEN
#define CONFIG_DEFAULT_VERDICT_CACHE_IPV4_PREFIXLEN 32
#endif

/// @brief Default prefixlen for IPv4 addresses when caching verdicts.
const volatile __u8 VERDICT_CACHE_IPV4_PREFIXLEN =
    CONFIG_DEFAULT_VERDICT_CACHE_IPV4_PREFIXLEN;

#ifndef CONFIG_DEFAULT_VERDICT_CACHE_IPV6_PREFIXLEN
#define CONFIG_DEFAULT_VERDICT_CACHE_IPV6_PREFIXLEN 64
#endif

/// @brief Default prefixlen for IPv6 addresses when caching verdicts.
const volatile __u8 VERDICT_CACHE_IPV6_PREFIXLEN =
    CONFIG_DEFAULT_VERDICT_CACHE_IPV6_PREFIXLEN;

#ifndef CONFIG_DEFAULT_VERDICT_CACHE_TTL_IPV4
#define CONFIG_DEFAULT_VERDICT_CACHE_TTL_IPV4 1800
#endif

/// @brief The TTL (in seconds) for caching verdicts based on client IPv4
/// addresses.
const volatile __u64 VERDICT_CACHE_TTL_IPV4 =
    CONFIG_DEFAULT_VERDICT_CACHE_TTL_IPV4;

#ifndef CONFIG_DEFAULT_VERDICT_CACHE_TTL_IPV6
#define CONFIG_DEFAULT_VERDICT_CACHE_TTL_IPV6 86400
#endif

/// @brief The TTL (in seconds) for caching verdicts based on client IPv6
/// addresses.
const volatile __u64 VERDICT_CACHE_TTL_IPV6 =
    CONFIG_DEFAULT_VERDICT_CACHE_TTL_IPV6;

#ifndef CONFIG_DEFAULT_VERDICT_FOR_UNKNOWN_PEER_ID
#define CONFIG_DEFAULT_VERDICT_FOR_UNKNOWN_PEER_ID PEER_VERDICT_DISALLOWED
#endif

/// @brief The verdict for unknown peer IDs that are not in the peer ID LPM
/// trie maps.
const volatile enum peer_verdict VERDICT_FOR_UNKNOWN_PEER_ID =
    CONFIG_DEFAULT_VERDICT_FOR_UNKNOWN_PEER_ID;

// === Verdict by Client IP ===

/// @brief Key for "ipset_filter_inner_map"
struct ipset_filter_inner_map_key {
    /// @brief CIDR prefix length (0-128).
    __u32 prefixlen;
    /// @brief The IP address. For IPv4 address, it should be mapped to IPv6
    /// (i.e., ::ffff:a.b.c.d).
    __u8 addr[16];
};

/// @brief Creates a new LPM trie key from an IPv4 CIDR.
/// @param key Pointer to the LPM trie key. We assume that it is initialized
/// with zero.
/// @param ipv4 IPv4 address (octet, network endian).
/// @param prefixlen Prefix length, should be within range 0..=32.
/// @return 0 on success, -1 on failure.
static __always_inline int
init_ipset_filter_inner_map_key_v4(struct ipset_filter_inner_map_key *key,
                                   const __be32 ipv4, const __u8 prefixlen)
{
    if (unlikely(key == NULL || prefixlen > 32)) {
        return -1;
    }

    key->prefixlen = 96 + prefixlen;

    // ::ffff:a.b.c.d (::a.b.c.d is deprecated)
    __builtin_memset(&key->addr[10], 0xff, 2);
    copy_nonoverlapping((const __u8 *)&ipv4, &key->addr[12], 4);

    return 0;
}

/// @brief Creates a new LPM trie key from an IPv6 CIDR.
/// @param key Pointer to the LPM trie key. We assume that it is initialized
/// with zero.
/// @param ipv6 Pointer to the IPv6 address.
/// @param prefixlen Prefix length, should be within range 0..=128.
/// @return 0 on success, -1 on failure.
static __always_inline int
init_ipset_filter_inner_map_key_v6(struct ipset_filter_inner_map_key *key,
                                   const struct in6_addr *ipv6,
                                   const __u8 prefixlen)
{
    if (unlikely(key == NULL || ipv6 == NULL || prefixlen > 128)) {
        return -1;
    }

    key->prefixlen = prefixlen;

    copy_nonoverlapping(ipv6->in6_u.u6_addr8, key->addr, 16);

    return 0;
}

/// @brief Value for "ipset_filter_inner_map"
struct ipset_filter_inner_map_value {
    /// @brief The verdict for the peer ID prefix, which can be
    /// PEER_VERDICT_DISALLOWED,
    enum peer_verdict verdict;

    /// @brief The TTL (in seconds) for the current entry. 0 means forever
    /// (i.e., fixed entry).
    __u64 ttl;

    /// @brief See "clock_gettime(CLOCK_BOOTTIME)", or "bpf_ktime_get_boot_ns"
    __u64 boot_ns;
};

/// @brief Map for peer verdicts based on client IP CIDR prefixes.
struct ipset_filter_inner_map {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, CONFIG_MAX_CIDR_LPM_TRIE_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct ipset_filter_inner_map_key);
    __type(value, struct ipset_filter_inner_map_value);
} ipset_filter_inner_map SEC(".maps");

/// @brief Array of maps for peer verdicts based on client IP CIDR prefixes.
///
/// The first map (index 0) is managed by the eBPF program itself; the control
/// plane may add more maps in runtime.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, CONFIG_MAX_IPSET_FILTER_MAP_ENTRIES);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, __u32);
    __array(values, struct ipset_filter_inner_map);
} ipset_filter_map SEC(".maps") = {
    .values = {&ipset_filter_inner_map},
};

struct get_verdict_by_client_ip_cb_ctx {
    const struct ipset_filter_inner_map_key *key;
    __u64 idx;
    enum peer_verdict verdict;
};

#define BPF_LOG_TOPIC "filter::get_verdict_by_client_ip_cb"
static long get_verdict_by_client_ip_cb(__u64 idx, void *ctx_p)
{
    struct get_verdict_by_client_ip_cb_ctx *ctx =
        (struct get_verdict_by_client_ip_cb_ctx *)ctx_p;

    ctx->idx = idx;

    struct ipset_filter_inner_map *map =
        bpf_map_lookup_elem(&ipset_filter_map, &idx);

    if (map == NULL) {
        // No more maps.
        return 1;
    }

    struct ipset_filter_inner_map_value *value =
        bpf_map_lookup_elem(map, ctx->key);

    if (value == NULL) {
        // Try next map.
        return 0;
    }

    if (value->ttl > 0) {
        __u64 boot_ns = bpf_ktime_get_boot_ns();

        if (boot_ns > value->boot_ns + value->ttl * NSEC_PER_SEC) {
            bpf_log_debug(
                "SRC %pi6 => matched but verdict expired, skipping (now=%llu, "
                "last=%llu, ttl=%llu)",
                ctx->key->addr, boot_ns, value->boot_ns, value->ttl);

            {
                int ret = bpf_map_delete_elem(map, ctx->key);

                if (unlikely(ret < 0)) {
                    bpf_log_error(
                        "unexpected: fail to delete expired entry: %d", ret);
                }
            }

            return 0;
        } else {
            value->boot_ns = boot_ns;
            ctx->verdict = value->verdict;
            return 1;
        }
    }

    return 0;
}
#undef BPF_LOG_TOPIC

#define BPF_LOG_TOPIC "filter::get_verdict_by_client_ip"
/// @brief Checks whether a peer should be banned based on its client IP
/// address.
///
/// @param key The peer's IP address to evaluate.
///
/// @return The verdict for the peer, which can be PEER_VERDICT_DISALLOWED or
/// PEER_VERDICT_ALLOWED. Returns PEER_VERDICT_UNDEFINED if there's no
/// matching verdict or the input is invalid.
static __always_inline enum peer_verdict
get_verdict_by_client_ip(const struct ipset_filter_inner_map_key *key)
{
    struct get_verdict_by_client_ip_cb_ctx ctx = {
        .key = key,
        .idx = 0,
        .verdict = PEER_VERDICT_UNDEFINED,
    };

    long (*cb_p)(__u64, void *) = &get_verdict_by_client_ip_cb;

    long ret = bpf_loop(CONFIG_MAX_IPSET_FILTER_MAP_ENTRIES, cb_p, &ctx, 0);

    if (ret > 0) {
        if (ctx.verdict == PEER_VERDICT_UNDEFINED) {
            bpf_log_trace("SRC %pI6 => no cached verdict found in %ld maps",
                          key->addr, ret - 1);
        } else {
            // Good, we have a valid verdict.
        }
    } else {
        bpf_log_error("unexpected: fail to iterate ipset_filter_map: %ld", ret);
    }

    return ctx.verdict;
}
#undef BPF_LOG_TOPIC

#define BPF_LOG_TOPIC "filter::get_verdict_by_client_ipv4"
/// @brief Checks whether a peer should be banned based on its client IP
/// address.
///
/// @param ipv4 The peer's IPv4 address to evaluate.
///
/// @return The verdict for the peer, which can be PEER_VERDICT_DISALLOWED or
/// PEER_VERDICT_ALLOWED. Returns PEER_VERDICT_UNDEFINED if there's no
/// matching verdict or the input is invalid.
static __always_inline enum peer_verdict
get_verdict_by_client_ipv4(const __be32 ipv4)
{

    struct ipset_filter_inner_map_key key = {0};

    if (init_ipset_filter_inner_map_key_v4(&key, ipv4, 32) < 0) {
        return PEER_VERDICT_UNDEFINED;
    }

    return get_verdict_by_client_ip(&key);
}
#undef BPF_LOG_TOPIC

#define BPF_LOG_TOPIC "filter::get_verdict_by_client_ipv6"
/// @brief Checks whether a peer should be banned based on its client IP
/// address.
///
/// @param ipv6 The peer's IPv6 address to evaluate.
///
/// @return The verdict for the peer, which can be PEER_VERDICT_DISALLOWED or
/// PEER_VERDICT_ALLOWED. Returns PEER_VERDICT_UNDEFINED if there's no
/// matching verdict or the input is invalid.
static __always_inline enum peer_verdict
get_verdict_by_client_ipv6(const struct in6_addr *ipv6)
{
    struct ipset_filter_inner_map_key key = {0};

    if (init_ipset_filter_inner_map_key_v6(&key, ipv6, 128) < 0) {
        return PEER_VERDICT_UNDEFINED;
    }

    return get_verdict_by_client_ip(&key);
}
#undef BPF_LOG_TOPIC

#define BPF_LOG_TOPIC "filter::cache_verdict"
/// @brief Caches the verdict we obtained according to the peer's client type,
/// so that we can quickly apply the verdict for subsequent packets from the
/// same peer (probably) according to its IP address.
///
/// @param key An IPv6 CIDR.
/// @param verdict The verdict to set, which should be PEER_VERDICT_DISALLOWED
/// or PEER_VERDICT_ALLOWED (though we don't check so).
/// @param ttl TTL in **seconds** for the verdict. 0 means forever (i.e., static
/// entry).
///
/// @return 0 on success, -1 on failure.
static __always_inline int
cache_verdict(const struct ipset_filter_inner_map_key *key,
              enum peer_verdict verdict, __u64 ttl)
{
    struct ipset_filter_inner_map_value value = {
        .verdict = verdict,
        .ttl = ttl,
        .boot_ns = 0,
    };

    if (ttl > 0) {
        value.boot_ns = bpf_ktime_get_boot_ns();
    }

    {
        int ret =
            bpf_map_update_elem(&ipset_filter_inner_map, key, &value, BPF_ANY);

        if (unlikely(ret < 0)) {
            bpf_log_error("unexpected: fail to update map: %d", ret);
            return -1;
        }
    }

    return 0;
}
#undef BPF_LOG_TOPIC

#define BPF_LOG_TOPIC "filter::cache_verdict_ipv4"
/// @brief Caches the verdict we obtained according to the peer's client type,
/// so that we can quickly apply the verdict for subsequent packets from the
/// same peer (probably) according to its IP address.
///
/// By default, we cache the verdict for 30 mins (i.e., 1800 seconds). and
/// assume that the whole "/24" IPv4 prefix is owned by the same peer (which is
/// a common practice for residential ISPs).
///
/// @param ipv4 The IPv4 address (in network endian).
/// @param verdict The verdict to set, which should be PEER_VERDICT_DISALLOWED
/// or PEER_VERDICT_ALLOWED (though we don't check so).
/// @param ttl TTL in **seconds** for the verdict. 0 means forever (i.e., static
/// entry).
///
/// @return 0 on success, -1 on failure.
static __always_inline int cache_verdict_ipv4(const __be32 ipv4,
                                              enum peer_verdict verdict)
{
    struct ipset_filter_inner_map_key key = {0};

    if (init_ipset_filter_inner_map_key_v4(&key, ipv4,
                                           VERDICT_CACHE_IPV4_PREFIXLEN) < 0) {
        return -1;
    }

    return cache_verdict(&key, verdict, VERDICT_CACHE_TTL_IPV4);
}
#undef BPF_LOG_TOPIC

#define BPF_LOG_TOPIC "filter::cache_verdict_ipv6"
/// @brief Caches the verdict we obtained according to the peer's client type,
/// so that we can quickly apply the verdict for subsequent packets from the
/// same peer (probably) according to its IP address.
///
/// By default, we cache the verdict for 24 hours (i.e., 86400 seconds). and
/// assume that the whole "/64" IPv6 prefix is owned by the same peer (which is
/// a common practice for residential ISPs).
///
/// @param ipv6 The IPv6 address (in network endian).
/// @param verdict The verdict to set, which should be PEER_VERDICT_DISALLOWED
/// or PEER_VERDICT_ALLOWED (though we don't check so).
/// @param ttl TTL in **seconds** for the verdict. 0 means forever (i.e., static
/// entry).
///
/// @return 0 on success, -1 on failure.
static __always_inline int cache_verdict_ipv6(const struct in6_addr *ipv6,
                                              enum peer_verdict verdict)
{
    struct ipset_filter_inner_map_key key = {0};

    if (init_ipset_filter_inner_map_key_v6(&key, ipv6,
                                           VERDICT_CACHE_IPV6_PREFIXLEN) < 0) {
        return -1;
    }

    return cache_verdict(&key, verdict, VERDICT_CACHE_TTL_IPV6);
}
#undef BPF_LOG_TOPIC

// === Verdict by Peer ID ===

/// @brief Key for "peer_id_filter_map"
struct peer_id_filter_map_key {
    /// @brief 8 * prefix string's actual length (i.e., bytes length to bits).
    __u32 len;
    /// @brief prefix string.
    __u8 prefix[CONFIG_PEER_ID_PREFIX_MAX_LENGTH];
};

/// @brief Value for "peer_id_filter_map"
struct peer_id_filter_map_value {
    /// @brief Null-terminated client name string, if known. Max 62 bytes.
    char name[CONFIG_PEER_CLIENT_NAME_MAX_LENGTH + 1];
    /// @brief The verdict for the packet, which can be
    /// PEER_VERDICT_DISALLOWED,
    enum peer_verdict verdict;
};

/// @brief Map for filtering traffics based on BitTorrent client type
/// (identified by the peer ID).
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, CONFIG_MAX_PEER_ID_LPM_TRIE_ENTRIES);
    __type(key, struct peer_id_filter_map_key);
    __type(value, struct peer_id_filter_map_value);
} peer_id_filter_map SEC(".maps");

/// @brief One peer ID is a 20-bytes ASCII string.
#define PEER_ID_LENGTH 20

#define BPF_LOG_TOPIC "filter::get_verdict_by_peer_id"
/// @brief Checks whether a peer should be banned based on its client type
/// (identified by the peer ID).
///
/// @param peer_id_str The 21 bytes null-terminated peer ID string to evaluate.
/// @param peer_client_name A string buffer which should at least accept
/// "CONFIG_PEER_CLIENT_NAME_MAX_LENGTH" bytes. Pass NULL if the caller does
/// not care about the client name; otherwise, pass a valid pointer to store the
/// client name string.
///
/// @return The verdict for the peer, which can be PEER_VERDICT_DISALLOWED or
/// PEER_VERDICT_ALLOWED. Returns PEER_VERDICT_UNDEFINED if there's no
/// matching verdict or the input is invalid.
static __always_inline enum peer_verdict
get_verdict_by_peer_id(const unsigned char *peer_id_str,
                       unsigned char *peer_client_name)
{
    if (unlikely(peer_id_str == NULL)) {
        return PEER_VERDICT_UNDEFINED;
    }

    struct peer_id_filter_map_key key = {
        .len = CONFIG_PEER_ID_PREFIX_MAX_LENGTH * 8,
        .prefix = {0},
    };

    copy_nonoverlapping(peer_id_str, key.prefix,
                        CONFIG_PEER_ID_PREFIX_MAX_LENGTH);

    struct peer_id_filter_map_value *value =
        bpf_map_lookup_elem(&peer_id_filter_map, &key);

    if (value == NULL) {
        bpf_log_info("Found unknown peer ID: '%s'", peer_id_str);
        return VERDICT_FOR_UNKNOWN_PEER_ID;
    }

    if (peer_client_name != NULL) {
        copy_nonoverlapping(value->name, peer_client_name,
                            CONFIG_PEER_CLIENT_NAME_MAX_LENGTH);
    }

    return value->verdict;
}
#undef BPF_LOG_TOPIC

#endif // FILTER_H
