//! Types shared by several requests and replies: MAC addresses,
//! interface targets, link state, counters and bridge VLAN entries.

/// Operational state (RFC 2863): whether a link can pass traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum OperState {
    /// The driver doesn't track the state. Loopback and many virtual links
    /// (dummy, tun) always report this; they pass traffic when admin up.
    Unknown,
    /// The device is missing, e.g. removed hardware.
    NotPresent,
    /// No carrier (e.g. no cable), or the link is admin down.
    Down,
    /// The link sits on another link that is down, e.g. a vlan whose
    /// parent is down.
    LowerLayerDown,
    /// In a test mode.
    Testing,
    /// Up, but waiting for something before it passes traffic (e.g.
    /// 802.1X authentication).
    Dormant,
    /// Can pass traffic.
    Up,
}

impl std::fmt::Display for OperState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OperState::Unknown => f.write_str("Unknown"),
            OperState::NotPresent => f.write_str("NotPresent"),
            OperState::Down => f.write_str("Down"),
            OperState::LowerLayerDown => f.write_str("LowerLayerDown"),
            OperState::Testing => f.write_str("Testing"),
            OperState::Dormant => f.write_str("Dormant"),
            OperState::Up => f.write_str("Up"),
        }
    }
}

impl From<u8> for OperState {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::Unknown,
            1 => Self::NotPresent,
            2 => Self::Down,
            3 => Self::LowerLayerDown,
            4 => Self::Testing,
            5 => Self::Dormant,
            6 => Self::Up,
            _ => Self::Unknown,
        }
    }
}

/// How the kernel makes a link's IPv6 link-local address
/// (`IN6_ADDR_GEN_MODE_*` in `<linux/if_link.h>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum AddrGenMode {
    /// From the MAC (EUI-64). The kernel default.
    Eui64,
    /// No link-local address.
    None,
    /// A stable address from a secret (RFC 7217).
    StablePrivacy,
    /// A random address.
    Random,
    /// A value this crate doesn't name.
    Unknown(u8),
}

impl AddrGenMode {
    /// The kernel's value for this mode.
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Eui64 => 0,
            Self::None => 1,
            Self::StablePrivacy => 2,
            Self::Random => 3,
            Self::Unknown(v) => v,
        }
    }
}

impl From<u8> for AddrGenMode {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::Eui64,
            1 => Self::None,
            2 => Self::StablePrivacy,
            3 => Self::Random,
            v => Self::Unknown(v),
        }
    }
}

/// Link duplex as ethtool reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum Duplex {
    /// Half duplex.
    Half,
    /// Full duplex.
    Full,
    /// Not known, e.g. the link is down.
    Unknown,
}

impl From<u8> for Duplex {
    fn from(v: u8) -> Self {
        match v {
            0x00 => Self::Half,
            0x01 => Self::Full,
            _ => Self::Unknown,
        }
    }
}

/// Bridge settings from a bridge link's `IFLA_INFO_DATA`.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct BridgeData {
    /// Whether VLAN filtering is on (`IFLA_BR_VLAN_FILTERING`).
    pub vlan_filtering: bool,
    /// VLAN EtherType the bridge uses, e.g. `0x8100` for 802.1Q.
    pub vlan_protocol: u16,
}

/// VLAN settings from a vlan link's `IFLA_INFO_DATA`.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct VlanData {
    /// VLAN id (1-4094).
    pub id: u16,
    /// VLAN EtherType, e.g. `0x8100` for 802.1Q or `0x88a8` for 802.1ad.
    pub protocol: u16,
}

/// Subset of the kernel's `rtnl_link_stats64`. Field order matches the kernel
/// struct so offsets line up with the wire format.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct LinkStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub multicast: u64,
    pub collisions: u64,
    // --- Not yet parsed; add when needed ---
    // pub rx_length_errors: u64,
    // pub rx_over_errors: u64,
    // pub rx_crc_errors: u64,
    // pub rx_frame_errors: u64,
    // pub rx_fifo_errors: u64,
    // pub rx_missed_errors: u64,
    // pub tx_aborted_errors: u64,
    // pub tx_carrier_errors: u64,
    // pub tx_fifo_errors: u64,
    // pub tx_heartbeat_errors: u64,
    // pub tx_window_errors: u64,
    // pub rx_compressed: u64,
    // pub tx_compressed: u64,
    // pub rx_nohandler: u64,
    // pub rx_otherhost_dropped: u64,
}

/// Kind-specific data of a link, for the kinds this crate parses.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum LinkData {
    /// A `bridge` link.
    Bridge(BridgeData),
    /// A `vlan` link.
    Vlan(VlanData),
}

// --- Bridge VLAN types ---

/// One VLAN on a bridge port: its id and `BRIDGE_VLAN_INFO_*` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct BridgeVlanEntry {
    /// VLAN id (1-4094).
    pub vid: u16,
    /// Kernel `BRIDGE_VLAN_INFO_*` bits; see the constants on this type.
    pub flags: u16,
}

impl BridgeVlanEntry {
    /// Also apply the operation to the bridge device itself, not just the
    /// port (kernel `BRIDGE_VLAN_INFO_MASTER`). Rarely what you want: to
    /// manage the bridge's own VLAN entries, target the bridge's ifindex
    /// directly instead. Note that *deleting* with this flag removes the
    /// VLAN from the bridge device even if other ports still use it.
    pub const MASTER: u16 = 1 << 0;
    /// Untagged frames arriving on the port are put in this VLAN
    /// (`BRIDGE_VLAN_INFO_PVID`).
    pub const PVID: u16 = 1 << 1;
    /// Frames in this VLAN leave the port untagged
    /// (`BRIDGE_VLAN_INFO_UNTAGGED`).
    pub const UNTAGGED: u16 = 1 << 2;

    /// Access-port VLAN: untagged on both ingress (PVID) and egress (UNTAGGED).
    pub fn access(vid: u16) -> Self {
        Self {
            vid,
            flags: Self::PVID | Self::UNTAGGED,
        }
    }

    /// Trunk native VLAN: carried untagged, same flags as an access VLAN.
    pub fn trunk_untagged(vid: u16) -> Self {
        Self {
            vid,
            flags: Self::PVID | Self::UNTAGGED,
        }
    }

    /// Trunk tagged VLAN: carried with 802.1Q tag, no PVID/UNTAGGED flags.
    pub fn trunk_tagged(vid: u16) -> Self {
        Self { vid, flags: 0 }
    }

    /// Whether [`PVID`](Self::PVID) is set.
    pub fn is_pvid(self) -> bool {
        self.flags & Self::PVID != 0
    }

    /// Whether [`UNTAGGED`](Self::UNTAGGED) is set.
    pub fn is_untagged(self) -> bool {
        self.flags & Self::UNTAGGED != 0
    }
}

/// Wrapper for displaying a MAC address as "aa:bb:cc:dd:ee:ff".
///
/// With the `serde` feature, serializes as that display string rather than
/// a byte array — JSON consumers want "78:55:36:00:85:90", not `[120, ...]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac(pub [u8; 6]);

#[cfg(feature = "serde")]
impl serde::Serialize for Mac {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl std::fmt::Display for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// Format a MAC address as "aa:bb:cc:dd:ee:ff".
pub fn format_mac(mac: &[u8; 6]) -> Mac {
    Mac(*mac)
}

/// The interface a single-interface request addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    Index(u32),
    Name(&'a str),
}
