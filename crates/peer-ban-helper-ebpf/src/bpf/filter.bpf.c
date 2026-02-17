// Copyright (C) 2026 Hantong Chen <>
//
// SPDX-License-Identifier: (GPL-2.0 WITH Linux-syscall-note) OR Apache-2.0

#include "filter.h"

#define BPF_LOG_TOPIC "filter::xdp_func_main"
SEC("xdp")
int xdp_func_main(struct xdp_md *ctx)
{
    struct reader r = {
        .data = (void *)(long)ctx->data,
        .data_end = (void *)(long)ctx->data_end,
    };

    // Parses Ethernet header
    struct ethhdr *ethhdr;

    {
        int ret = parse_ethhdr(&r, &ethhdr);

        if (unlikely(ret < 0)) {
            return XDP_DROP;
        }
    }

    __u16 proto_l3 = bpf_ntohs(ethhdr->h_proto);
    struct iphdr *iphdr;
    struct ipv6hdr *ipv6hdr;

    __u8 proto_l4 = 0;
    struct tcphdr *tcphdr;
    struct udphdr *udphdr;
    struct utphdr_v1 *utphdr;

    __u16 s_port = 0;
    __u16 d_port = 0;

    enum peer_verdict verdict = PEER_VERDICT_UNDEFINED;

    // Parse IP header.
    if (proto_l3 == ETH_P_IP) {
        {
            int ret = parse_ipv4hdr(&r, &iphdr);

            if (unlikely(ret < 0)) {
                return XDP_DROP;
            }
        }

        {
            int ret = skip_ipv4_options(&r, iphdr);

            if (unlikely(ret < 0)) {
                return XDP_DROP;
            }
        }

        proto_l4 = iphdr->protocol;
    } else if (proto_l3 == ETH_P_IPV6) {
        {
            int ret = parse_ipv6hdr(&r, &ipv6hdr);

            if (unlikely(ret < 0)) {
                return XDP_DROP;
            }
        }

        {
            int ret = skip_ipv6_extensions(&r, ipv6hdr);

            if (unlikely(ret < 0)) {
                return XDP_DROP;
            }
        }

        proto_l4 = ipv6hdr->nexthdr;
    } else {
#ifdef CONFIG_DEBUG_PRINT_UNSUPPRTED_ETHERNET_TYPE
        bpf_log_trace(
            "SMAC %s DMAC %s => unsupported ethernet header type: 0x%04x",
            bpf_log_format_mac(ethhdr->h_source),
            bpf_log_format_mac(ethhdr->h_dest), proto_l3);
#endif
        return XDP_PASS;
    }

    // Parse TCP / UDP header.
    if (proto_l4 == IPPROTO_TCP) {
        {
            int ret = parse_tcphdr(&r, &tcphdr);

            if (unlikely(ret < 0)) {
                return XDP_DROP;
            }
        }

        s_port = bpf_ntohs(tcphdr->source);
        d_port = bpf_ntohs(tcphdr->dest);

        // Skip non-BitTorrent traffic
        if (d_port < BITTORRENT_PORT_RANGE_L ||
            d_port > BITTORRENT_PORT_RANGE_H) {
            return XDP_PASS;
        }

        // Calculate the length of the TCP segment.
        __u16 tcp_segment_len = bpf_ntohs(iphdr->tot_len) -
                                BPF_CORE_READ_BITFIELD(iphdr, ihl) * 4 -
                                BPF_CORE_READ_BITFIELD(tcphdr, doff) * 4;

        // For TCP segments that carry BitTorrent handshake messages, the PSH
        // flag will be set.
        if (!BPF_CORE_READ_BITFIELD(tcphdr, psh) || tcp_segment_len == 0) {
            __u8 tcp_flags = ((__u8 *)tcphdr)[13];

            if (proto_l3 == ETH_P_IP && iphdr != NULL) {
                bpf_log_trace("SRC %pI4:%u DST %pI4:%u => TCP segment ignored: "
                              "flags=0x%02x, seq=%u, ack=%u",
                              &iphdr->saddr, s_port, &iphdr->daddr, d_port,
                              tcp_flags, bpf_ntohl(tcphdr->seq),
                              bpf_ntohl(tcphdr->ack_seq));
            } else if (proto_l3 == ETH_P_IPV6 && ipv6hdr != NULL) {
                bpf_log_trace(
                    "SRC [%pI6]:%u DST [%pI6]:%u => TCP segment ignored: "
                    "flags=0x%02x, seq=%u, ack=%u",
                    &ipv6hdr->saddr, s_port, &ipv6hdr->daddr, d_port, tcp_flags,
                    bpf_ntohl(tcphdr->seq), bpf_ntohl(tcphdr->ack_seq));
            } else {
                // unreachable?
            }

            return XDP_PASS;
        }
    } else if (proto_l4 == IPPROTO_UDP) {
        {
            int ret = parse_udphdr(&r, &udphdr);

            if (unlikely(ret < 0)) {
                return XDP_DROP;
            }
        }

        s_port = bpf_ntohs(udphdr->source);
        d_port = bpf_ntohs(udphdr->dest);

        // Skip non-BitTorrent traffic
        if (d_port < BITTORRENT_PORT_RANGE_L ||
            d_port > BITTORRENT_PORT_RANGE_H) {
            return XDP_PASS;
        }

        // Skip BT-DHT traffic.
        if (is_dht(&r)) {
            if (proto_l3 == ETH_P_IP && iphdr != NULL) {
                bpf_log_trace(
                    "SRC %pI4:%u DST %pI4:%u => probably a DHT packet, skipped",
                    &iphdr->saddr, s_port, &iphdr->daddr, d_port);
            } else if (proto_l3 == ETH_P_IPV6 && ipv6hdr != NULL) {
                bpf_log_trace("SRC [%pI6]:%u DST [%pI6]:%u => probably a DHT "
                              "packet, skipped",
                              &ipv6hdr->saddr, s_port, &ipv6hdr->daddr, d_port);
            } else {
                // unreachable?
            }

            return XDP_PASS;
        }

        {
            int ret = parse_utp_hdr(&r, &utphdr);

            if (ret < 0) {
                // Probably not a uTP packet, but we cannot be sure. Just skip
                // it.
                return XDP_PASS;
            }
        }

        {
            int ret = skip_utp_extensions(&r, utphdr);

            if (ret < 0) {
                return XDP_PASS;
            }
        }

        // For uTP packets that carry BitTorrent handshake messages, the type
        // must be ST_DATA.
        if (utphdr->type != UTP_TYPE_ST_DATA) {
            if (proto_l3 == ETH_P_IP && iphdr != NULL) {
                bpf_log_trace("SRC %pI4:%u DST %pI4:%u => uTP packet ignored: "
                              "type=%u, cid=%u, "
                              "seq=%u, ack=%u",
                              &iphdr->saddr, s_port, &iphdr->daddr, d_port,
                              utphdr->type, bpf_ntohs(utphdr->connection_id),
                              bpf_ntohl(utphdr->seq_nr),
                              bpf_ntohl(utphdr->ack_nr));
            } else if (proto_l3 == ETH_P_IPV6 && ipv6hdr != NULL) {
                bpf_log_trace(
                    "SRC [%pI6]:%u DST [%pI6]:%u => uTP packet ignored, "
                    "type=%u, cid=%u, seq=%u, ack=%u",
                    &ipv6hdr->saddr, s_port, &ipv6hdr->daddr, d_port,
                    utphdr->type, bpf_ntohs(utphdr->connection_id),
                    bpf_ntohl(utphdr->seq_nr), bpf_ntohl(utphdr->ack_nr));
            } else {
                // unreachable?
            }

            return XDP_PASS;
        }
    } else {
#ifdef CONFIG_DEBUG_PRINT_UNSUPPRTED_PROTOCOL
        if (proto_l3 == ETH_P_IP && iphdr != NULL) {
            bpf_log_trace("SRC %pI4 DST %pI4 => Unsupported protocol: %d",
                          &iphdr->saddr, &iphdr->daddr, proto_l4);
        } else if (proto_l3 == ETH_P_IPV6 && ipv6hdr != NULL) {
            bpf_log_trace("SRC [%pI6] DST [%pI6] => Unsupported protocol: %d",
                          &ipv6hdr->saddr, &ipv6hdr->daddr, proto_l4);
        } else {
            // unreachable?
        }
#endif

        return XDP_PASS;
    }

    // === VERDICT LOGIC STARTS HERE ===

    struct bittorrent_handshake_msg *msg = NULL;

    // Since some implementation may generate a non-ASCII peer ID, we filter
    // out non-ASCII characters to avoid issues in log printing.
    unsigned char peer_id_str[PEER_ID_LENGTH + 1] = {0};

    // Store the client name for logging. This is not necessary for the
    // filtering logic.
    unsigned char client_name_str[CONFIG_PEER_CLIENT_NAME_MAX_LENGTH + 1] = {0};

    // Verdict by client IP.
    {
        if (proto_l3 == ETH_P_IP && iphdr != NULL) {
            verdict = get_verdict_by_client_ipv4(iphdr->saddr);
        } else if (proto_l3 == ETH_P_IPV6 && ipv6hdr != NULL) {
            verdict = get_verdict_by_client_ipv6(&ipv6hdr->saddr);
        } else {
            // unreachable?
        }

        if (verdict != PEER_VERDICT_UNDEFINED) {
            goto verdict;
        }
    }

    // Verdict by peer ID.
    {
        {
            int ret = parse_bittorrent_handshake_msg(&r, &msg);

            if (ret < 0) {
                goto verdict;
            }
        }

        // Copy peer ID string and ensure it's null-terminated for safe logging.
#pragma unroll
        for (int i = 0; i < PEER_ID_LENGTH; i++) {
            if (IS_ASCII(msg->peer_id[i])) {
                peer_id_str[i] = msg->peer_id[i];
            } else {
                peer_id_str[i] = 255;
            }
        }

        verdict = get_verdict_by_peer_id(peer_id_str, client_name_str);

        if (verdict == PEER_VERDICT_DISALLOWED) {
            if (proto_l3 == ETH_P_IP && iphdr != NULL) {
                cache_verdict_ipv4(iphdr->saddr, verdict);
            } else if (proto_l3 == ETH_P_IPV6 && ipv6hdr != NULL) {
                cache_verdict_ipv6(&ipv6hdr->saddr, verdict);
            } else {
                // unreachable?
            }
        }

        // No need to goto verdict, this is the last step.
        // if (verdict != PEER_VERDICT_UNDEFINED) {
        //     goto verdict;
        // }
    }

verdict:
    if (proto_l3 == ETH_P_IP && iphdr != NULL) {
        bpf_log_debug("SRC %pI4:%u DST %pI4:%u PROTO %u => verdict=%u "
                      "peer_id='%s' ('%s') client='%s'",
                      &iphdr->saddr, s_port, &iphdr->daddr, d_port, proto_l4,
                      verdict, msg ? (char *)peer_id_str : "N/A",
                      msg ? HEX_ENCODE(msg->peer_id) : "N/A",
                      msg ? (char *)client_name_str : "N/A");
    } else if (proto_l3 == ETH_P_IPV6 && ipv6hdr != NULL) {
        bpf_log_debug("SRC [%pI6]:%u DST [%pI6]:%u PROTO %u => verdict=%u "
                      "peer_id='%s' ('%s') client='%s'",
                      &ipv6hdr->saddr, s_port, &ipv6hdr->daddr, d_port,
                      proto_l4, verdict, msg ? (char *)peer_id_str : "N/A",
                      msg ? HEX_ENCODE(msg->peer_id) : "N/A",
                      msg ? (char *)client_name_str : "N/A");
    } else {
        // unreachable?
    }

    if (verdict == PEER_VERDICT_DISALLOWED) {
        return XDP_DROP;
    } else {
        return XDP_PASS;
    }
}
#undef BPF_LOG_TOPIC

#define BPF_LOG_TOPIC "filter::tc_egress_func_main"
SEC("tc/egress")
int tc_egress_func_main(struct __sk_buff *skb)
{
    // `ingress_ifindex` will be 0 if a process on the host originated the
    // packet.
    if (skb->ingress_ifindex == NOWHERE_IFINDEX) {
        return TC_ACT_OK;
    }

    struct reader r = {
        .data = (void *)(long)skb->data,
        .data_end = (void *)(long)skb->data_end,
    };

    // Parses Ethernet header
    struct ethhdr *ethhdr;

    {
        int ret = parse_ethhdr(&r, &ethhdr);

        if (unlikely(ret < 0)) {
            return TC_ACT_OK;
        }
    }

    __u16 proto_l3 = bpf_ntohs(ethhdr->h_proto);
    struct iphdr *iphdr;
    struct ipv6hdr *ipv6hdr;

    enum peer_verdict verdict = PEER_VERDICT_UNDEFINED;

    // Parse IP header.
    if (proto_l3 == ETH_P_IP) {
        {
            int ret = parse_ipv4hdr(&r, &iphdr);

            if (unlikely(ret < 0)) {
                return TC_ACT_OK;
            }
        }

        verdict = get_verdict_by_client_ipv4(iphdr->saddr);
    } else if (proto_l3 == ETH_P_IPV6) {
        {
            int ret = parse_ipv6hdr(&r, &ipv6hdr);

            if (unlikely(ret < 0)) {
                return TC_ACT_OK;
            }
        }

        verdict = get_verdict_by_client_ipv6(&ipv6hdr->saddr);
    } else {
#ifdef CONFIG_DEBUG_PRINT_UNSUPPRTED_ETHERNET_TYPE
        bpf_log_trace(
            "SMAC %s DMAC %s => unsupported ethernet header type: 0x%04x",
            bpf_log_format_mac(ethhdr->h_source),
            bpf_log_format_mac(ethhdr->h_dest), proto_l3);
#endif
        return TC_ACT_OK;
    }

    if (proto_l3 == ETH_P_IP && iphdr != NULL) {
        bpf_log_debug("DST %pI4 => verdict=%u", &iphdr->daddr, verdict);
    } else if (proto_l3 == ETH_P_IPV6 && ipv6hdr != NULL) {
        bpf_log_debug("DST %pI6 => verdict=%u", &ipv6hdr->daddr, verdict);
    } else {
        // unreachable?
    }

    if (verdict == PEER_VERDICT_DISALLOWED) {
        return TC_ACT_SHOT;
    } else {
        return TC_ACT_OK;
    }
}
#undef BPF_LOG_TOPIC

const char _license[] SEC("license") = "GPL";
