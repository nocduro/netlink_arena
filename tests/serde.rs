// With the `serde` feature on, every reply type `Netlink::get` returns
// implements `Serialize`. A missing derive is a compile error here.
#![cfg(feature = "serde")]

use netlink_arena::devlink::DevlinkHandle;
use netlink_arena::devlink::port::DevlinkPort;
use netlink_arena::ethtool::link_mode::{EthtoolLinkMode, EthtoolLinkModeDump};
use netlink_arena::rtnetlink::address::AddrInfo;
use netlink_arena::rtnetlink::bridge_vlan::BridgeVlanDump;
use netlink_arena::rtnetlink::link::{LinkDump, LinkInfo};
use netlink_arena::rtnetlink::neighbour::NeighInfo;
use netlink_arena::rtnetlink::route::RouteInfo;

fn is_serialize<T: serde::Serialize + ?Sized>() {}

#[test]
fn reply_types_implement_serialize() {
    is_serialize::<LinkDump<'_>>();
    is_serialize::<LinkInfo<'_>>();
    is_serialize::<AddrInfo<'_>>();
    is_serialize::<RouteInfo>();
    is_serialize::<NeighInfo>();
    is_serialize::<BridgeVlanDump<'_>>();
    is_serialize::<EthtoolLinkModeDump<'_>>();
    is_serialize::<EthtoolLinkMode<'_>>();
    is_serialize::<DevlinkHandle<'_>>();
    is_serialize::<DevlinkPort<'_>>();
}
