//! Ethtool over generic netlink: per-port speed, duplex and autoneg.
//! This is the part of netlink that the `ethtool` command uses.

/// Generic netlink family name to resolve for ethtool requests.
pub const ETHTOOL_GENL_NAME: &str = "ethtool";

pub(crate) mod bitset;
pub mod link_mode;
