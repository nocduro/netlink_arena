// Tests for RTM_GETADDR request building and address dump parsing.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_arena::netlink::*;
use netlink_arena::rtnetlink::address::*;

// ---- Helpers ----

/// Build a synthetic RTM_NEWADDR message with standard IPv4 attributes.
fn build_newaddr_v4(
    index: u32,
    prefix_len: u8,
    scope: u8,
    addr: [u8; 4],
    local: [u8; 4],
    broadcast: Option<[u8; 4]>,
    label: Option<&str>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWADDR, 0, 1);

    let ifaddr = IfAddrMsg {
        family: 2, // AF_INET
        prefix_len,
        flags: 0,
        scope,
        index,
    };
    ifaddr.write_to(&mut buf);

    write_attr(&mut buf, IFA_ADDRESS, &addr);
    write_attr(&mut buf, IFA_LOCAL, &local);

    if let Some(bcast) = broadcast {
        write_attr(&mut buf, IFA_BROADCAST, &bcast);
    }
    if let Some(lbl) = label {
        write_attr_str(&mut buf, IFA_LABEL, lbl);
    }

    patch_length(&mut buf, msg_offset);
    buf
}

/// Build a synthetic RTM_NEWADDR message with IPv6 attributes.
fn build_newaddr_v6(index: u32, prefix_len: u8, scope: u8, addr: [u8; 16]) -> Vec<u8> {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWADDR, 0, 1);

    let ifaddr = IfAddrMsg {
        family: 10, // AF_INET6
        prefix_len,
        flags: 0,
        scope,
        index,
    };
    ifaddr.write_to(&mut buf);

    write_attr(&mut buf, IFA_ADDRESS, &addr);

    patch_length(&mut buf, msg_offset);
    buf
}

/// Append NLMSG_DONE trailer.
fn with_done(mut buf: Vec<u8>) -> Vec<u8> {
    let done_offset = write_header(&mut buf, NLMSG_DONE, 0, 1);
    patch_length(&mut buf, done_offset);
    buf
}

// ---- Build request tests ----

#[test]
fn build_addr_dump_request_valid() {
    let mut buf = Vec::new();
    DumpAddrs.write(&mut buf, 1, 0);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len as usize, buf.len());
    assert_eq!(hdr.r#type, RTM_GETADDR);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP);
    assert_eq!(hdr.seq, 1);

    let msg = IfAddrMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(msg.family, 0); // AF_UNSPEC
    assert_eq!(msg.index, 0);
}

#[test]
fn build_addr_dump_by_index_request_sets_index() {
    let mut buf = Vec::new();
    GetAddrs { index: 42 }.write(&mut buf, 5, 0);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.r#type, RTM_GETADDR);
    assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_DUMP); // still a dump
    assert_eq!(hdr.seq, 5);

    let msg = IfAddrMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(msg.family, 0); // AF_UNSPEC
    assert_eq!(msg.index, 42);
}

/// The (type, payload) of each attribute after the IfAddrMsg.
fn addr_request_attrs(buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
    netlink_arena::attr::attrs(&buf[NLMSG_HEADER_SIZE + IFADDRMSG_SIZE..])
        .map(|a| {
            let a = a.unwrap();
            (a.ty, a.data.to_vec())
        })
        .collect()
}

#[test]
fn build_new_addr_v4_request() {
    let mut buf = Vec::new();
    NewAddr::new(7, Ipv4Addr::new(192, 0, 2, 1), 24).write(&mut buf, 3, 0);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len as usize, buf.len());
    assert_eq!(hdr.r#type, RTM_NEWADDR);
    assert_eq!(
        hdr.flags,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    );
    assert_eq!(hdr.seq, 3);

    let msg = IfAddrMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(msg.family, 2); // AF_INET
    assert_eq!(msg.prefix_len, 24);
    assert_eq!(msg.flags, 0);
    assert_eq!(msg.scope, RT_SCOPE_UNIVERSE);
    assert_eq!(msg.index, 7);

    assert_eq!(
        addr_request_attrs(&buf),
        vec![
            (IFA_LOCAL, vec![192, 0, 2, 1]),
            (IFA_ADDRESS, vec![192, 0, 2, 1]),
        ]
    );
}

#[test]
fn build_new_addr_v6_request() {
    let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut buf = Vec::new();
    NewAddr::new(9, addr, 64).write(&mut buf, 4, 0);

    let hdr = NlMsgHeader::read_from(&buf).unwrap();
    assert_eq!(hdr.len as usize, buf.len());
    assert_eq!(hdr.r#type, RTM_NEWADDR);
    assert_eq!(
        hdr.flags,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    );

    let msg = IfAddrMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(msg.family, 10); // AF_INET6
    assert_eq!(msg.prefix_len, 64);
    assert_eq!(msg.flags, 0);
    // The kernel ignores IPv6 scope.
    assert_eq!(msg.scope, RT_SCOPE_UNIVERSE);
    assert_eq!(msg.index, 9);

    assert_eq!(
        addr_request_attrs(&buf),
        vec![
            (IFA_LOCAL, addr.octets().to_vec()),
            (IFA_ADDRESS, addr.octets().to_vec()),
        ]
    );
}

#[test]
fn build_new_addr_ipv4_loopback_is_host_scope() {
    for (address, scope) in [
        (Ipv4Addr::new(127, 0, 0, 2), RT_SCOPE_HOST),
        (Ipv4Addr::new(127, 255, 255, 254), RT_SCOPE_HOST),
        (Ipv4Addr::new(128, 0, 0, 1), RT_SCOPE_UNIVERSE),
    ] {
        let mut buf = Vec::new();
        NewAddr::new(1, address, 8).write(&mut buf, 1, 0);
        let msg = IfAddrMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
        assert_eq!(msg.scope, scope, "{address}");
    }
    // IPv6 loopback isn't special-cased.
    let mut buf = Vec::new();
    NewAddr::new(1, Ipv6Addr::LOCALHOST, 128).write(&mut buf, 1, 0);
    let msg = IfAddrMsg::read_from(&buf[NLMSG_HEADER_SIZE..]).unwrap();
    assert_eq!(msg.scope, RT_SCOPE_UNIVERSE);
}

#[test]
fn build_delete_addr_request_has_the_new_addr_body() {
    for (address, prefix_len) in [
        (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 16),
        (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 8),
        (
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            64,
        ),
    ] {
        let mut new = Vec::new();
        NewAddr::new(5, address, prefix_len).write(&mut new, 8, 0);
        let mut del = Vec::new();
        DeleteAddr {
            index: 5,
            address,
            prefix_len,
        }
        .write(&mut del, 8, 0);

        let hdr = NlMsgHeader::read_from(&del).unwrap();
        assert_eq!(hdr.len as usize, del.len());
        assert_eq!(hdr.r#type, RTM_DELADDR);
        // No CREATE / EXCL: those mean something only to a NEW.
        assert_eq!(hdr.flags, NLM_F_REQUEST | NLM_F_ACK);

        // Everything after the header is the same.
        assert_eq!(
            new[NLMSG_HEADER_SIZE..],
            del[NLMSG_HEADER_SIZE..],
            "{address}"
        );
    }
}

// ---- Parse tests ----

#[test]
fn parse_single_ipv4_address() {
    let msg = build_newaddr_v4(
        2,
        24,
        RT_SCOPE_UNIVERSE,
        [192, 168, 1, 100],
        [192, 168, 1, 100],
        Some([192, 168, 1, 255]),
        Some("eth0"),
    );
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let addrs = parse_addr_dump(&arena, &buf).unwrap();

    assert_eq!(addrs.len(), 1);
    let a = &addrs[0];
    assert_eq!(a.family, 2);
    assert_eq!(a.prefix_len, 24);
    assert_eq!(a.scope, RT_SCOPE_UNIVERSE);
    assert_eq!(a.index, 2);
    assert_eq!(a.address, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))));
    assert_eq!(a.local, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100))));
    assert_eq!(
        a.broadcast,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255)))
    );
    assert_eq!(a.label, Some("eth0"));
}

#[test]
fn parse_single_ipv6_address() {
    // ::1 (loopback)
    let mut addr = [0u8; 16];
    addr[15] = 1;

    let msg = build_newaddr_v6(1, 128, RT_SCOPE_HOST, addr);
    let buf = with_done(msg);

    let arena = bumpalo::Bump::new();
    let addrs = parse_addr_dump(&arena, &buf).unwrap();

    assert_eq!(addrs.len(), 1);
    let a = &addrs[0];
    assert_eq!(a.family, 10);
    assert_eq!(a.prefix_len, 128);
    assert_eq!(a.scope, RT_SCOPE_HOST);
    assert_eq!(a.index, 1);
    assert_eq!(
        a.address,
        Some(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)))
    );
    assert!(a.broadcast.is_none());
    assert!(a.label.is_none());
}

#[test]
fn parse_multiple_addresses_on_same_interface() {
    let mut buf = Vec::new();

    // Two IPv4 addresses on eth0 (index 2)
    buf.extend(build_newaddr_v4(
        2,
        24,
        RT_SCOPE_UNIVERSE,
        [192, 168, 1, 100],
        [192, 168, 1, 100],
        Some([192, 168, 1, 255]),
        Some("eth0"),
    ));
    buf.extend(build_newaddr_v4(
        2,
        24,
        RT_SCOPE_UNIVERSE,
        [10, 0, 0, 1],
        [10, 0, 0, 1],
        Some([10, 0, 0, 255]),
        Some("eth0"),
    ));

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let addrs = parse_addr_dump(&arena, &buf).unwrap();

    assert_eq!(addrs.len(), 2);
    assert_eq!(addrs[0].index, 2);
    assert_eq!(addrs[1].index, 2);
    assert_eq!(
        addrs[0].address,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)))
    );
    assert_eq!(
        addrs[1].address,
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
    );
}

#[test]
fn parse_addresses_across_interfaces() {
    let mut buf = Vec::new();

    // lo: 127.0.0.1/8
    buf.extend(build_newaddr_v4(
        1,
        8,
        RT_SCOPE_HOST,
        [127, 0, 0, 1],
        [127, 0, 0, 1],
        None,
        Some("lo"),
    ));

    // eth0: 192.168.1.100/24
    buf.extend(build_newaddr_v4(
        2,
        24,
        RT_SCOPE_UNIVERSE,
        [192, 168, 1, 100],
        [192, 168, 1, 100],
        Some([192, 168, 1, 255]),
        Some("eth0"),
    ));

    // eth0: ::1 (IPv6)
    let mut v6_addr = [0u8; 16];
    v6_addr[0] = 0xfe;
    v6_addr[1] = 0x80;
    v6_addr[15] = 1;
    buf.extend(build_newaddr_v6(2, 64, RT_SCOPE_LINK, v6_addr));

    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let addrs = parse_addr_dump(&arena, &buf).unwrap();

    assert_eq!(addrs.len(), 3);

    // lo
    assert_eq!(addrs[0].index, 1);
    assert_eq!(addrs[0].label, Some("lo"));

    // eth0 IPv4
    assert_eq!(addrs[1].index, 2);
    assert_eq!(addrs[1].family, 2);

    // eth0 IPv6
    assert_eq!(addrs[2].index, 2);
    assert_eq!(addrs[2].family, 10);
    assert_eq!(addrs[2].prefix_len, 64);
}

#[test]
fn parse_empty_addr_dump() {
    let buf = with_done(Vec::new());

    let arena = bumpalo::Bump::new();
    let addrs = parse_addr_dump(&arena, &buf).unwrap();
    assert_eq!(addrs.len(), 0);
}

#[test]
fn parse_addr_with_extended_flags() {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWADDR, 0, 1);

    let ifaddr = IfAddrMsg {
        family: 2,
        prefix_len: 24,
        flags: 0x01, // u8 flags (IFA_F_SECONDARY)
        scope: 0,
        index: 2,
    };
    ifaddr.write_to(&mut buf);

    write_attr(&mut buf, IFA_ADDRESS, &[192, 168, 1, 100]);
    write_attr(&mut buf, IFA_LOCAL, &[192, 168, 1, 100]);
    // Extended flags (u32) supersede the u8 flags
    write_attr_u32(&mut buf, IFA_FLAGS, IFA_F_PERMANENT);

    patch_length(&mut buf, msg_offset);
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let addrs = parse_addr_dump(&arena, &buf).unwrap();

    assert_eq!(addrs.len(), 1);
    // Should use extended flags, not the u8 from IfAddrMsg
    assert_eq!(addrs[0].flags, IFA_F_PERMANENT);
}

#[test]
fn parse_addr_without_extended_flags_uses_ifaddrmsg() {
    let mut buf = Vec::new();
    let msg_offset = write_header(&mut buf, RTM_NEWADDR, 0, 1);

    let ifaddr = IfAddrMsg {
        family: 2,
        prefix_len: 24,
        flags: 0x01, // IFA_F_SECONDARY
        scope: 0,
        index: 2,
    };
    ifaddr.write_to(&mut buf);

    write_attr(&mut buf, IFA_ADDRESS, &[10, 0, 0, 1]);
    write_attr(&mut buf, IFA_LOCAL, &[10, 0, 0, 1]);
    // No IFA_FLAGS attribute

    patch_length(&mut buf, msg_offset);
    let buf = with_done(buf);

    let arena = bumpalo::Bump::new();
    let addrs = parse_addr_dump(&arena, &buf).unwrap();

    assert_eq!(addrs.len(), 1);
    // Falls back to u8 flags from IfAddrMsg
    assert_eq!(addrs[0].flags, 0x01);
}
