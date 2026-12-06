// Live-kernel WRITE tests, run inside a private network namespace.
//
// The read-only live tests (live_kernel.rs) need no privilege, but creating
// links does. Rather than skip or require root, each test re-execs this test
// binary under `unshare -rn`: that maps the invoking user to root in a new
// user namespace and gives it a fresh network namespace, so the writes are
// both permitted and unable to touch the real host network.
//
// If `unshare` is missing or unprivileged user namespaces are disabled, the
// test prints why and passes — a CI environment without them should not fail
// the build, but it must say so rather than look like it ran.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::time::{Duration, Instant};

use bumpalo::Bump;
use netlink_arena::Netlink;
use netlink_arena::error::Error;
use netlink_arena::rtnetlink::address::{
    DeleteAddr, GetAddrs, IFA_F_SECONDARY, NewAddr, RT_SCOPE_HOST,
};
use netlink_arena::rtnetlink::bridge_vlan::{AddBridgeVlans, DelBridgeVlans, DumpBridgeVlans};
use netlink_arena::rtnetlink::link::{DeleteLink, DumpLinks, GetLink, NewLink, SetLink};
use netlink_arena::sys::{EADDRNOTAVAIL, EEXIST, ENETDOWN};
use netlink_arena::types::{AddrGenMode, BridgeVlanEntry, LinkData, Mac, Target};

/// Set in the re-exec'd child so it runs the test body instead of spawning
/// another child. Recursion is impossible by construction, not by detection.
const MARKER: &str = "NETLINK_ARENA_NETNS_TEST";

/// Declare a test whose body runs inside a private network namespace,
/// with an open route socket already verified to be isolated:
///
/// ```ignore
/// netns_test! {
///     fn my_test(sock) { sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap(); }
/// }
/// ```
///
/// Expands to a `#[test]` fn that re-execs itself under `unshare` (see
/// [`enter_netns`]), binds `Netlink` to the caller-named
/// `$sock`, and runs [`assert_isolated`] before the body. The macro
/// passes the fn's own name to libtest's `--exact` filter, so the two
/// can never drift — a mismatch would run zero tests in the child, exit
/// 0, and pass silently.
///
/// There is deliberately no cleanup arm: the namespace dies with the
/// child process and takes every link in it along, so teardown is free
/// by construction.
macro_rules! netns_test {
    ($(#[$attr:meta])* fn $name:ident($sock:ident) $body:block) => {
        $(#[$attr])*
        #[test]
        fn $name() {
            if !enter_netns(stringify!($name)) {
                return;
            }
            let mut $sock = Netlink::new().unwrap();
            assert_isolated(&mut $sock);
            $body
        }
    };
}

/// Returns true when the caller should run the test body — i.e. we are the
/// child, already inside the namespace. In the parent this spawns the child
/// and returns false, so the body is skipped.
///
/// `name` must be this test's function name; libtest's `--exact` filter is
/// how the child is told which single test to run.
fn enter_netns(name: &str) -> bool {
    if std::env::var_os(MARKER).is_some() {
        return true;
    }

    let exe = std::env::current_exe().expect("current_exe");
    let status = Command::new("unshare")
        .arg("--map-root-user")
        .arg("--net")
        .arg(&exe)
        .arg(name)
        .arg("--exact")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env(MARKER, "1")
        .status();

    match status {
        Ok(s) if s.success() => false,
        Ok(s) => panic!("netns child for {name} failed: {s}"),
        Err(e) => {
            eprintln!("SKIPPED {name}: cannot run `unshare --map-root-user --net`: {e}");
            false
        }
    }
}

/// A fresh netns has exactly one interface, so this doubles as a check that
/// the re-exec actually landed somewhere isolated — if it didn't, the tests
/// below would be creating links on the developer's real machine.
fn assert_isolated(sock: &mut Netlink) {
    let arena = Bump::new();
    let links = sock.get(&arena, &DumpLinks).unwrap();
    let names: Vec<_> = links.iter().map(|i| i.name).collect();
    assert_eq!(
        names,
        vec!["lo"],
        "not in a private netns; refusing to write"
    );
}

netns_test! {
    fn create_vlan_over_a_bridge(sock) {
        sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        let arena = Bump::new();
        let bridge = sock
            .get(&arena, &GetLink { target: Target::Name("br-test") })
            .unwrap()
            .expect("bridge exists after create");

        sock.apply(&NewLink::new("br-test.100").vlan(bridge.index, 100)).unwrap();

        // Re-read through the parse path the daemon uses, so this pins the
        // round trip and not just the syscall's return code.
        let arena = Bump::new();
        let vlan = sock
            .get(&arena, &GetLink { target: Target::Name("br-test.100") })
            .unwrap()
            .expect("vlan exists after create");

        assert_eq!(vlan.link_kind, Some("vlan"));
        match vlan.link_data {
            Some(LinkData::Vlan(data)) => {
                assert_eq!(data.id, 100);
                // The kernel default we deliberately don't write: 802.1Q.
                assert_eq!(data.protocol, 0x8100);
            }
            other => panic!("expected vlan link data, got {other:?}"),
        }
        // IFLA_LINK is how the reconcile pairs an observed vlan with its
        // parent — a mismatch there must read as drift, not be invisible.
        assert_eq!(
            vlan.link_index,
            Some(bridge.index),
            "vlan must name its parent"
        );
    }
}

netns_test! {
    /// Why `create_vlan` never asks for IFF_UP: requesting up while the parent is
    /// down fails with ENETDOWN — the order the system apply actually hits — and
    /// once the parent is up the kernel ups the vlan unprompted.
    fn vlan_admin_state_follows_the_parent(sock) {
        const IFF_UP: u32 = 1;

        // A bridge is created administratively up (it has no lower device
        // to be waiting on) — pin that before forcing it down for the
        // parent-down half of this test.
        sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();
        assert_eq!(
            bridge.flags & IFF_UP,
            IFF_UP,
            "create_bridge must bring the bridge up"
        );

        // Parent down: the vlan create still succeeds, and the vlan is
        // down with it.
        sock.apply(&SetLink::new(bridge.index).down()).unwrap();
        sock.apply(&NewLink::new("br-test.42").vlan(bridge.index, 42)).unwrap();

        let arena = Bump::new();
        let vlan = sock
            .get(&arena, &GetLink { target: Target::Name("br-test.42") })
            .unwrap()
            .unwrap();
        assert_eq!(vlan.flags & IFF_UP, 0, "vlan is down while its parent is");

        // Upping the vlan while the parent is down is ENETDOWN — the
        // exact code the system apply tolerates, counting on the auto-up
        // below to finish the job.
        let err = sock
            .apply(&SetLink::new(vlan.index).up())
            .expect_err("upping a vlan under a down parent must fail");
        match err {
            Error::Kernel { errno, .. } => {
                assert_eq!(errno, ENETDOWN);
            }
            other => panic!("expected a netlink errno, got {other:?}"),
        }

        // Bringing the parent up brings the vlan up, unprompted. Wait for
        // it: kernel 7.3 does this from deferred work.
        sock.apply(&SetLink::new(bridge.index).up()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let arena = Bump::new();
            let vlan = sock
                .get(&arena, &GetLink { target: Target::Name("br-test.42") })
                .unwrap()
                .unwrap();
            if vlan.flags & IFF_UP == IFF_UP {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the kernel ups a vlan when its lower device comes up"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

netns_test! {
    /// A vlan created while its parent is *already* up does NOT come up on
    /// its own — 8021q's auto-up fires only on the parent's down→up
    /// transition. This is the case the system apply hits at runtime (the
    /// bridge is long up when a tagged in-band commit lands), and why the
    /// apply ups the link explicitly right after creating it.
    fn vlan_created_under_an_up_parent_stays_down_until_upped(sock) {
        const IFF_UP: u32 = 1;

        sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();
        assert_eq!(bridge.flags & IFF_UP, IFF_UP, "bridge is up from create");

        sock.apply(&NewLink::new("br-test.7").vlan(bridge.index, 7)).unwrap();
        let arena = Bump::new();
        let vlan = sock.get(&arena, &GetLink { target: Target::Name("br-test.7") }).unwrap().unwrap();
        assert_eq!(
            vlan.flags & IFF_UP,
            0,
            "no parent transition, no auto-up — the vlan is born down"
        );

        sock.apply(&SetLink::new(vlan.index).up()).unwrap();
        let arena = Bump::new();
        let vlan = sock.get(&arena, &GetLink { target: Target::Name("br-test.7") }).unwrap().unwrap();
        assert_eq!(vlan.flags & IFF_UP, IFF_UP);
    }
}

netns_test! {
    /// Deleting a vlan link is the unwind half of the apply, and it must leave
    /// the parent alone — the reconcile deletes stale mgmt interfaces without
    /// touching the bridge they hang off.
    fn delete_vlan_leaves_the_parent(sock) {
        sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();
        sock.apply(&NewLink::new("br-test.100").vlan(bridge.index, 100)).unwrap();

        let arena = Bump::new();
        let vlan = sock
            .get(&arena, &GetLink { target: Target::Name("br-test.100") })
            .unwrap()
            .unwrap();
        sock.apply(&DeleteLink { index: vlan.index }).unwrap();

        let arena = Bump::new();
        assert!(
            sock.get(&arena, &GetLink { target: Target::Name("br-test.100") })
                .unwrap()
                .is_none(),
            "vlan link should be gone"
        );
        assert!(
            sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().is_some(),
            "deleting the vlan must not take the bridge with it"
        );
    }
}

netns_test! {
    /// Two vlans on one parent: the case an in-band management VLAN plus a
    /// second tagged interface hits, and the one where a shared-buffer bug in
    /// the request builder would show up as the second create failing.
    fn two_vlans_on_one_parent(sock) {
        sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();

        sock.apply(&NewLink::new("br-test.100").vlan(bridge.index, 100)).unwrap();
        sock.apply(&NewLink::new("br-test.200").vlan(bridge.index, 200)).unwrap();

        for (name, vid) in [("br-test.100", 100u16), ("br-test.200", 200)] {
            let arena = Bump::new();
            let link = sock.get(&arena, &GetLink { target: Target::Name(name) }).unwrap().unwrap();
            match link.link_data {
                Some(LinkData::Vlan(d)) => assert_eq!(d.id, vid),
                other => panic!("{name}: expected vlan data, got {other:?}"),
            }
        }
    }
}

netns_test! {
    /// The bridge device's own VLAN membership, managed with the `self`
    /// flag: tagged frames only pass up to a vlan link over the bridge when
    /// the bridge device is a member of that VLAN, so the in-band management
    /// apply needs add/del/observe on the bridge's own entries. Also pins
    /// why the flag exists at all: the flagless call routes through the
    /// device's master, and a bridge has none.
    fn bridge_device_vlan_membership_needs_self(sock) {
        sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();

        assert!(
            sock.apply(&AddBridgeVlans { index: bridge.index, vlans: &[BridgeVlanEntry::trunk_tagged(100)], on_self: false })
                .is_err(),
            "flagless add on the bridge itself has no master to route through"
        );

        sock.apply(&AddBridgeVlans { index: bridge.index, vlans: &[BridgeVlanEntry::trunk_tagged(100)], on_self: true })
            .unwrap();

        let vids_of = |sock: &mut Netlink, index: u32| -> Vec<u16> {
            let arena = Bump::new();
            let dump = sock.get(&arena, &DumpBridgeVlans).unwrap();
            dump.by_index(index)
                .map(|e| e.vlans.iter().map(|v| v.vid).collect())
                .unwrap_or_default()
        };

        // Alongside the kernel's default_pvid entry, not instead of it.
        assert_eq!(vids_of(&mut sock, bridge.index), vec![1, 100]);

        sock.apply(&DelBridgeVlans { index: bridge.index, vids: &[100], on_self: true }).unwrap();
        assert_eq!(vids_of(&mut sock, bridge.index), vec![1]);
    }
}

netns_test! {
    /// A dummy link takes the operations a physical port does — enslave
    /// to a bridge, MTU, admin up, VLAN membership via its master — so
    /// it can stand in for a port in netns tests.
    fn dummy_link_takes_port_operations(sock) {
        const IFF_UP: u32 = 1;

        sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        sock.apply(&NewLink::new("dummy0").dummy()).unwrap();

        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();
        let port = sock
            .get(&arena, &GetLink { target: Target::Name("dummy0") })
            .unwrap()
            .expect("dummy exists after create");
        assert_eq!(port.link_kind, Some("dummy"));

        sock.apply(&SetLink::new(port.index)
                .controller(bridge.index)
                .mtu(9216)
                .up())
        .unwrap();
        // Enslaved: the flagless VLAN add routes through the master.
        sock.apply(&AddBridgeVlans { index: port.index, vlans: &[BridgeVlanEntry::trunk_tagged(100)], on_self: false })
            .unwrap();

        let arena = Bump::new();
        let port = sock.get(&arena, &GetLink { target: Target::Name("dummy0") }).unwrap().unwrap();
        assert_eq!(port.master_index, Some(bridge.index));
        assert_eq!(port.mtu, 9216);
        assert_eq!(port.flags & IFF_UP, IFF_UP);
    }
}

netns_test! {
    /// A duplicate create must fail rather than silently succeed: NLM_F_EXCL is
    /// what makes the reconcile's "create if missing" safe to retry.
    fn duplicate_vlan_create_is_an_error(sock) {
        sock.apply(&NewLink::new("br-test").bridge().vlan_filtering(true).up()).unwrap();
        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();

        sock.apply(&NewLink::new("br-test.100").vlan(bridge.index, 100)).unwrap();
        assert!(
            sock.apply(&NewLink::new("br-test.100").vlan(bridge.index, 100)).is_err(),
            "NLM_F_EXCL must make the second create fail"
        );
    }
}

netns_test! {
    /// A MAC set at create or by SetLink reads back unchanged, and a
    /// bridge created with a MAC keeps it when a port joins.
    fn mac_set_at_create_and_by_set_link(sock) {
        let bridge_mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
        let port_mac = Mac([0x02, 0, 0, 0, 0, 0x00]);
        sock.apply(&NewLink::new("br-test").bridge().mac(bridge_mac).up()).unwrap();
        sock.apply(&NewLink::new("dummy0").dummy()).unwrap();

        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();
        let port = sock.get(&arena, &GetLink { target: Target::Name("dummy0") }).unwrap().unwrap();
        assert_eq!(bridge.mac, Some(bridge_mac));

        // The port's MAC is lower than the bridge's: without an explicit
        // MAC, the bridge would take it.
        sock.apply(&SetLink::new(port.index).mac(port_mac)).unwrap();
        sock.apply(&SetLink::new(port.index).controller(bridge.index)).unwrap();

        let arena = Bump::new();
        let bridge = sock.get(&arena, &GetLink { target: Target::Name("br-test") }).unwrap().unwrap();
        let port = sock.get(&arena, &GetLink { target: Target::Name("dummy0") }).unwrap().unwrap();
        assert_eq!(port.mac, Some(port_mac));
        assert_eq!(bridge.mac, Some(bridge_mac), "bridge keeps its MAC when a port joins");
    }
}

netns_test! {
    /// addr_gen_mode reads back, a link set to None before it comes up
    /// gets no IPv6 link-local, and a link-local the link already has
    /// stays.
    fn addr_gen_mode_none_stops_the_link_local(sock) {
        sock.apply(&NewLink::new("dummy0").dummy()).unwrap();
        sock.apply(&NewLink::new("dummy1").dummy().up()).unwrap();
        let arena = Bump::new();
        let d0 = sock.get(&arena, &GetLink { target: Target::Name("dummy0") }).unwrap().unwrap();
        let d1 = sock.get(&arena, &GetLink { target: Target::Name("dummy1") }).unwrap().unwrap();
        assert_eq!(d0.addr_gen_mode, Some(AddrGenMode::Eui64), "kernel default");
        assert_eq!(addresses(&mut sock, d1.index), 1, "dummy1 came up with one");

        sock.apply(&SetLink::new(d0.index).addr_gen_mode(AddrGenMode::None)).unwrap();
        sock.apply(&SetLink::new(d0.index).up()).unwrap();
        sock.apply(&SetLink::new(d1.index).addr_gen_mode(AddrGenMode::None)).unwrap();

        let arena = Bump::new();
        let d0_after = sock.get(&arena, &GetLink { target: Target::Name("dummy0") }).unwrap().unwrap();
        assert_eq!(d0_after.addr_gen_mode, Some(AddrGenMode::None));
        assert_eq!(addresses(&mut sock, d0.index), 0, "came up with mode None");
        assert_eq!(addresses(&mut sock, d1.index), 1, "existing address stays");
    }
}

netns_test! {
    /// ipv6_disabled follows the sysctl, and is None once an MTU below
    /// 1280 takes the link's IPv6 state away.
    fn ipv6_disabled_follows_the_sysctl(sock) {
        let index = dummy(&mut sock);
        let read = |sock: &mut Netlink| {
            let arena = Bump::new();
            let link = sock.get(&arena, &GetLink { target: Target::Index(index) }).unwrap().unwrap();
            (link.ipv6_disabled, link.addr_gen_mode.is_some())
        };
        assert_eq!(read(&mut sock), (Some(false), true), "kernel default");

        let sysctl = "/proc/sys/net/ipv6/conf/dummy0/disable_ipv6";
        std::fs::write(sysctl, "1").unwrap();
        assert_eq!(read(&mut sock), (Some(true), true));
        std::fs::write(sysctl, "0").unwrap();
        assert_eq!(read(&mut sock), (Some(false), true));

        sock.apply(&SetLink::new(index).mtu(1000)).unwrap();
        assert_eq!(read(&mut sock), (None, false));
    }
}

netns_test! {
    fn ipv4_address_round_trip(sock) {
        let index = dummy(&mut sock);
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        sock.apply(&NewAddr::new(index, address, 24)).unwrap();

        let arena = Bump::new();
        let addrs = sock.get(&arena, &GetAddrs { index }).unwrap();
        assert_eq!(addrs.len(), 1, "{addrs:?}");
        let a = &addrs[0];
        assert_eq!(a.family, 2);
        assert_eq!(a.prefix_len, 24);
        assert_eq!(a.index, index);
        assert_eq!(a.local, Some(address));
        assert_eq!(a.address, Some(address));
        assert_eq!(a.broadcast, None, "no broadcast unless asked for");

        sock.apply(&DeleteAddr { index, address, prefix_len: 24 }).unwrap();
        assert_eq!(addrs_of(&mut sock, index), vec![]);
    }
}

netns_test! {
    fn ipv6_address_round_trip(sock) {
        let index = dummy(&mut sock);
        let address = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        sock.apply(&NewAddr::new(index, address, 64)).unwrap();

        let arena = Bump::new();
        let addrs = sock.get(&arena, &GetAddrs { index }).unwrap();
        assert_eq!(addrs.len(), 1, "{addrs:?}");
        let a = &addrs[0];
        assert_eq!(a.family, 10);
        assert_eq!(a.prefix_len, 64);
        assert_eq!(a.address, Some(address));
        assert_eq!(a.local, None, "IPv6 without a peer has no IFA_LOCAL");

        sock.apply(&DeleteAddr { index, address, prefix_len: 64 }).unwrap();
        assert_eq!(addrs_of(&mut sock, index), vec![]);
    }
}

netns_test! {
    /// Adding an existing address is EEXIST and leaves it in place.
    fn duplicate_address_add_is_eexist(sock) {
        let index = dummy(&mut sock);
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        for (address, prefix_len) in [(v4, 24), (v6, 64)] {
            sock.apply(&NewAddr::new(index, address, prefix_len)).unwrap();
            let err = sock
                .apply(&NewAddr::new(index, address, prefix_len))
                .expect_err("second add of the same address must fail");
            assert_eq!(err.errno(), Some(EEXIST), "{address}: {err:?}");
        }
        assert_eq!(addrs_of(&mut sock, index), vec![(v4, 24), (v6, 64)]);
    }
}

netns_test! {
    /// Deleting at the wrong prefix length, or an absent address, is
    /// EADDRNOTAVAIL.
    fn delete_address_needs_the_prefix_len(sock) {
        let index = dummy(&mut sock);
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        for (address, prefix_len, wrong) in [(v4, 24, 16), (v6, 64, 48)] {
            sock.apply(&NewAddr::new(index, address, prefix_len)).unwrap();
            let err = sock
                .apply(&DeleteAddr { index, address, prefix_len: wrong })
                .expect_err("delete with the wrong prefix length must fail");
            assert_eq!(err.errno(), Some(EADDRNOTAVAIL), "{address}/{wrong}: {err:?}");
        }
        assert_eq!(addrs_of(&mut sock, index), vec![(v4, 24), (v6, 64)]);

        let absent_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        let absent_v6 = IpAddr::V6("2001:db8::99".parse::<Ipv6Addr>().unwrap());
        for (address, prefix_len) in [(absent_v4, 24), (absent_v6, 64)] {
            let err = sock
                .apply(&DeleteAddr { index, address, prefix_len })
                .expect_err("deleting an address the interface lacks must fail");
            assert_eq!(err.errno(), Some(EADDRNOTAVAIL), "{address}: {err:?}");
        }
    }
}

netns_test! {
    /// 127.0.0.2/8 on `lo` needs host scope; universe scope is EINVAL.
    fn ipv4_loopback_address_on_lo(sock) {
        let arena = Bump::new();
        let lo = sock.get(&arena, &GetLink { target: Target::Name("lo") }).unwrap().unwrap();
        // Bringing lo up gives it 127.0.0.1/8.
        sock.apply(&SetLink::new(lo.index).up()).unwrap();

        let address = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        sock.apply(&NewAddr::new(lo.index, address, 8)).unwrap();

        let arena = Bump::new();
        let addrs = sock.get(&arena, &GetAddrs { index: lo.index }).unwrap();
        let a = addrs
            .iter()
            .find(|a| a.local == Some(address))
            .unwrap_or_else(|| panic!("127.0.0.2 not on lo: {addrs:?}"));
        assert_eq!(a.scope, RT_SCOPE_HOST);
        assert_eq!(a.flags & IFA_F_SECONDARY, IFA_F_SECONDARY, "same subnet as 127.0.0.1/8");

        sock.apply(&DeleteAddr { index: lo.index, address, prefix_len: 8 }).unwrap();
        let arena = Bump::new();
        let addrs = sock.get(&arena, &GetAddrs { index: lo.index }).unwrap();
        assert!(addrs.iter().all(|a| a.local != Some(address)), "{addrs:?}");
    }
}

netns_test! {
    /// A secondary goes with its primary. IPv4 allows the same address at
    /// another prefix length; IPv6 doesn't.
    fn ipv4_secondaries_and_prefix_lengths(sock) {
        // The netns inherits the host's setting, which systemd turns on.
        for conf in ["all", "default"] {
            let path = format!("/proc/sys/net/ipv4/conf/{conf}/promote_secondaries");
            std::fs::write(&path, "0").unwrap_or_else(|e| panic!("{path}: {e}"));
        }

        let index = dummy(&mut sock);
        let primary = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let secondary = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        sock.apply(&NewAddr::new(index, primary, 24)).unwrap();
        sock.apply(&NewAddr::new(index, secondary, 24)).unwrap();
        sock.apply(&NewAddr::new(index, primary, 16)).unwrap();

        let arena = Bump::new();
        let addrs = sock.get(&arena, &GetAddrs { index }).unwrap();
        let flags_of = |address, prefix_len| {
            addrs
                .iter()
                .find(|a| a.local == Some(address) && a.prefix_len == prefix_len)
                .unwrap_or_else(|| panic!("{address}/{prefix_len} missing: {addrs:?}"))
                .flags
        };
        assert_eq!(flags_of(primary, 24) & IFA_F_SECONDARY, 0);
        assert_eq!(flags_of(secondary, 24) & IFA_F_SECONDARY, IFA_F_SECONDARY);
        assert_eq!(flags_of(primary, 16) & IFA_F_SECONDARY, 0, "its own subnet");

        sock.apply(&DeleteAddr { index, address: primary, prefix_len: 24 }).unwrap();
        assert_eq!(
            addrs_of(&mut sock, index),
            vec![(primary, 16)],
            "the /24 secondary goes with its primary"
        );

        let v6 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        sock.apply(&NewAddr::new(index, v6, 64)).unwrap();
        let err = sock
            .apply(&NewAddr::new(index, v6, 48))
            .expect_err("IPv6 allows an address once per interface");
        assert_eq!(err.errno(), Some(EEXIST), "{err:?}");
    }
}

/// Create a dummy link, left down, and return its index.
fn dummy(sock: &mut Netlink) -> u32 {
    sock.apply(&NewLink::new("dummy0").dummy()).unwrap();
    let arena = Bump::new();
    sock.get(
        &arena,
        &GetLink {
            target: Target::Name("dummy0"),
        },
    )
    .unwrap()
    .expect("dummy exists after create")
    .index
}

/// The link's (address, prefix length) pairs, sorted.
fn addrs_of(sock: &mut Netlink, index: u32) -> Vec<(IpAddr, u8)> {
    let arena = Bump::new();
    let mut addrs: Vec<_> = sock
        .get(&arena, &GetAddrs { index })
        .unwrap()
        .iter()
        .map(|a| (a.local.or(a.address).expect("an address"), a.prefix_len))
        .collect();
    addrs.sort();
    addrs
}

/// How many addresses the link with this index has.
fn addresses(sock: &mut Netlink, index: u32) -> usize {
    let arena = Bump::new();
    sock.get(&arena, &GetAddrs { index })
        .unwrap()
        .iter()
        .filter(|a| a.index == index)
        .count()
}
