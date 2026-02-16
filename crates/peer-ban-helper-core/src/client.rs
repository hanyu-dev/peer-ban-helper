//! Known clients.

use crate::Verdict;

/// Known clients' info.
///
/// Reference:
///
/// - https://wiki.theory.org/BitTorrentSpecification#peer_id
/// - https://github.com/webtorrent/bittorrent-peerid/blob/master/index.js
/// - https://github.com/transmission/transmission/blob/main/libtransmission/clients.cc
/// - https://github.com/PBH-BTN/Sparkle3/blob/master/src/main/java/com/ghostchu/btn/sparkle/util/PeerIdParser.java
pub static KNOWN_CLIENTS: &[ClientInfo] = &[
    ClientInfo {
        prefix: "-7T",
        name: "aTorrent for Android",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AB",
        name: "AnyEvent::BitTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AD",
        name: "Advanced Download Manager",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AG",
        name: "Ares",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AL",
        name: "Anitorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AR",
        name: "Arctic",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AT",
        name: "Artemis",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AV",
        name: "Avicora",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AX",
        name: "BitPump",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-AZ",
        name: "Azureus",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-A~",
        name: "Ares",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BB",
        name: "BitBuddy",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BC",
        name: "BitComet",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BE",
        name: "Baretorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BF",
        name: "Bitflu",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BG",
        name: "BTG",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BH",
        name: "BitZilla",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BI",
        name: "BiglyBT",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BL",
        name: "BitBlinder",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BM",
        name: "BitMagnet",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BN",
        name: "Baidu Netdisk",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-BOW",
        name: "Bits on Wheels",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BP",
        name: "BitTorrent Pro",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BR",
        name: "BitRocket",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BS",
        name: "BTSlave",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BT",
        name: "BitTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BW",
        name: "BitWombat",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-BX",
        name: "Bittorrent X",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-Bt",
        name: "Bt",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-CB",
        name: "Shareaza Plus",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-CD",
        name: "Enhanced CTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-CT",
        name: "CTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-DE",
        name: "DelugeTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-DL",
        name: "Dandanplay",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-DP",
        name: "Propagate Data Client",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-EB",
        name: "EBit",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-ES",
        name: "electric sheep",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-FC",
        name: "FileCroc",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-FD",
        name: "FDM",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-FG",
        name: "FlashGet",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-FL",
        name: "Folx",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-FT",
        name: "FoxTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-FW",
        name: "FrostWire",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-FX",
        name: "Freebox BitTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-G3",
        name: "G3 Torrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-GP",
        name: "Gopeed",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-GR",
        name: "GetRight",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-GS",
        name: "GSTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-GT",
        name: "anacrolix/torrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-HK",
        name: "Hekate",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-HL",
        name: "Halite",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-HM",
        name: "hMule",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-HN",
        name: "Hydranode",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-IL",
        name: "iLivid",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-JS",
        name: "Justseed.it client",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-JT",
        name: "JavaTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-KG",
        name: "KGet",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-KT",
        name: "KTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-LC",
        name: "LeechCraft",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-LH",
        name: "LH-ABC",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-LK",
        name: "linkage",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-LP",
        name: "Lphant",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-LT",
        name: "libtorrent (Rasterbar)",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-LW",
        name: "LimeWire",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-Lr",
        name: "LibreTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-MG",
        name: "MediaGet",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-MK",
        name: "Meerkat",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-ML",
        name: "MLDonkey",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-MO",
        name: "MonoTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-MP",
        name: "MooPolice",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-MR",
        name: "Miro",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-MT",
        name: "MoonlightTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-NB",
        name: "Net::BitTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-NE",
        name: "BT Next Evolution",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-NX",
        name: "Net Transport",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-OS",
        name: "OneSwarm",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-OT",
        name: "OmegaTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-PB",
        name: "Protocol::BitTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-PC",
        name: "CacheLogic",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-PD",
        name: "Pando",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-PE",
        name: "PeerProject",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-PI",
        name: "PicoTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-PT",
        name: "Popcorn Time",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-QD",
        name: "QQDownload",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-QT",
        name: "Qt 4 Torrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-RM",
        name: "RUM Torrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-RT",
        name: "Retriever",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-RZ",
        name: "RezTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-SB",
        name: "Swiftbit",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-SD",
        name: "Thunder",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-SG",
        name: "GS Torrent",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-SM",
        name: "SoMud",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-SN",
        name: "ShareNET",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-SP",
        name: "BitSpirit",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-SS",
        name: "SwarmScope",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-ST",
        name: "SymTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-SZ",
        name: "Shareaza",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-S~",
        name: "Shareaza alpha/beta",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-TB",
        name: "Torch",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-TE",
        name: "terasaur Seed Bank",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-TG",
        name: "Torrent GO",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-TL",
        name: "Tribler",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-TN",
        name: "TorrentDotNET",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-TR",
        name: "Transmission",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-TS",
        name: "Torrentstorm",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-TT",
        name: "TuoTu",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-UE",
        name: "uTorrent Embedded",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-UL",
        name: "uLeecher!",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-UM",
        name: "uTorrent for Mac",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-UT",
        name: "uTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-UW",
        name: "uTorrent Web",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-VG",
        name: "Vagaa",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-WD",
        name: "WebTorrent Desktop",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-WS",
        name: "HTTP Seed",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-WT",
        name: "BitLet",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-WW",
        name: "WebTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-WY",
        name: "FireTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-XC",
        name: "Xtorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-XF",
        name: "Xfplay",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-XL",
        name: "Xunlei",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "-XS",
        name: "XSwifter",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-XT",
        name: "XanTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-XX",
        name: "Xtorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-ZO",
        name: "Zona",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-ZT",
        name: "ZipTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-aria2-",
        name: "Aria2",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-bk",
        name: "BitKitten",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-lt",
        name: "libTorrent (Rakshasa)",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-pX",
        name: "pHoeniX",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-pb",
        name: "pbTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-qB",
        name: "qBittorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-st",
        name: "sharktorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "-tT",
        name: "tTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "10------",
        name: "JVtorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "346-",
        name: "TorrentTopia",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "A",
        name: "ABC",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "A2",
        name: "aria2",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "AP",
        name: "AllPeers",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "AZ2500BT",
        name: "BitTyrant (Azureus Mod)",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "BG",
        name: "BTGetit",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "BLZ",
        name: "Blizzard Downloader",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "BM",
        name: "BitMagnet",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "BTDWV-",
        name: "Deadman Walking",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "BTM",
        name: "BTuga Revolution",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "BTuga",
        name: "BTugaXP",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "BitLet",
        name: "BitLet",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "DNA",
        name: "BitTorrent DNA",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "FD6",
        name: "Free Download Manager 6",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "LIME",
        name: "Limewire",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "M",
        name: "BitTorrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "Mbrst",
        name: "burst!",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "O",
        name: "Osprey Permaseed",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "OP",
        name: "Opera",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "P87.P---",
        name: "BitTorrent Plus!",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "PEERAPP",
        name: "PeerApp",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "PRC.P---",
        name: "BitTorrent Plus!",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "Pando",
        name: "Pando",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "Plus",
        name: "Plus!",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "Q",
        name: "Queen Bee",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "QVOD",
        name: "QVOD",
        verdict: Verdict::Disallowed,
    },
    ClientInfo {
        prefix: "R",
        name: "Tribler",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "RS",
        name: "Rufus",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "S",
        name: "Shad0w",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "S3",
        name: "Amazon S3",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "S3-",
        name: "Amazon AWS S3",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "S587Plus",
        name: "BitTorrent Plus!",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "T",
        name: "BitTornado",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "T00---0",
        name: "Teeweety",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "TB",
        name: "Top-BT",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "TIX",
        name: "Tixati",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "U",
        name: "UPnP NAT Bit Torrent",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "XBT",
        name: "XBT Client",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "a00---0",
        name: "Swarmy",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "a02---0",
        name: "Swarmy",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "arclight",
        name: "Hurricane Electric",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "aria2-",
        name: "aria2",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "btfans",
        name: "SimpleBT",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "btpd",
        name: "BT Protocol Daemon",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "btuga",
        name: "BTugaXP",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "eX",
        name: "eXeem",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "martini",
        name: "Martini Man",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "oernu",
        name: "BTugaXP",
        verdict: Verdict::Allowed,
    },
    ClientInfo {
        prefix: "turbobt",
        name: "TurboBT",
        verdict: Verdict::Allowed,
    },
];

#[derive(Debug, Clone, Copy)]
/// See [`KNOWN_CLIENTS`].
pub struct ClientInfo {
    /// The Peer ID prefix used by this client.
    pub prefix: &'static str,

    /// The name of this client.
    pub name: &'static str,

    /// The verdict for peers using this client.
    pub verdict: Verdict,
}

#[cfg(test)]
mod smoking {
    use super::KNOWN_CLIENTS;

    #[test]
    fn validate_known_clients() {
        for client in KNOWN_CLIENTS {
            assert!(
                !client.prefix.is_empty() && client.prefix.len() <= 8,
                "unexpected prefix length: {:?}",
                client.prefix
            );
            assert!(
                client.prefix.is_ascii(),
                "unexpected non-ASCII prefix: {:?}",
                client.prefix
            );
            assert!(
                !client.name.is_empty() && client.name.len() <= 62,
                "unexpected name length: {:?}",
                client.name
            );
            assert!(
                client.name.is_ascii(),
                "unexpected non-ASCII name: {:?}",
                client.name
            );
        }

        for i in 1..KNOWN_CLIENTS.len() {
            assert!(
                KNOWN_CLIENTS[i - 1].prefix < KNOWN_CLIENTS[i].prefix,
                "unexpected order: {:?} > {:?}",
                KNOWN_CLIENTS[i - 1].prefix,
                KNOWN_CLIENTS[i].prefix
            );
        }
    }
}
