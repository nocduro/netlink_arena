# netlink_arena

Arena-allocated netlink client for Linux.

- Minimal dependencies ([`bumpalo`](https://docs.rs/bumpalo), optional `serde` feature).
- Requests are plain structs.
- Replies parse into a caller-owned arena, so a dump costs a few heap allocations (growing logarithmically with its size), not a few per interface.
- High performance ([benchmarks](#performance-comparison)).

Add to your project with `cargo add netlink_arena`.

Parts of this crate are inspired by code from:

- https://github.com/CleverCloud/nlrs
- https://github.com/rust-netlink

## Documentation

On [docs.rs](https://docs.rs/netlink_arena)

## Example

See all examples in [`examples/`](examples/).

```rust
use netlink_arena::{Bump, Netlink};
use netlink_arena::rtnetlink::link::{DumpLinks, GetLink, SetLink};

fn main() -> Result<(), netlink_arena::error::Error> {
    let mut netlink = Netlink::new()?;
    let arena = Bump::new();

    // Read: list every interface.
    let links = netlink.get(&arena, &DumpLinks)?;
    for link in &links {
        println!("{} {}", link.index, link.name);
    }

    // Change: set eth0's MTU. Needs CAP_NET_ADMIN or root to write to the kernel.
    // See examples/bridge_setup.rs for how to test without configuring your current system.
    let eth0 = netlink.get(&arena, &GetLink::by_name("eth0"))?.expect("eth0 exists");
    netlink.apply(&SetLink::new(eth0.index).mtu(9000))?;
    Ok(())
}
```

## What it supports

**rtnetlink**
- Links: dump, get by index or name; create bridge, vlan and dummy
  links; set admin state, MTU and master; set bridge VLAN filtering;
  delete. Parses stats64, link kind, and bridge / vlan kind data.
- Bridge VLANs: dump; add and delete on a port or on the bridge itself.
- Addresses: dump, or dump one interface by index; add and delete.
- Neighbours: dump, or dump one interface by index.
- Routes: dump.

**ethtool** (generic netlink)
- Link modes: dump, get; set forced speed or autoneg advertisement.
  Compact and verbose bitsets both parse.

**devlink** (generic netlink)
- Devices: dump. Ports: dump, get, split, unsplit.

Anything else: implement `Request` (or `GenlCommand`) for your own struct and use `attr::attrs` to parse; see `examples/custom_parser.rs`.


## Design

- Sans-IO protocol layer. Can test against captured responses from the kernel.
- Parsing has no `unsafe`; the only `unsafe` is the `AF_NETLINK` syscall layer.
- Blocking; async could be layered on top thanks to the sans-IO core.
- Caller input that can't be encoded is rejected before sending.

## Requirements

- Little-endian Linux only; other targets will fail to compile.
- Linux 4.20 or newer (for `NETLINK_GET_STRICT_CHK`); the ethtool requests need 5.6 or newer.
- Rust 1.86 or newer.

## Cargo features

Add the `serde` feature to support serializing parsed responses:

```toml
netlink_arena = { version = "0.1", features = ["serde"] }
```

## Status

Pre-1.0: the API may change between minor versions.

Known gaps:
- A non-UTF-8 interface name fails the whole link dump.
- `NLM_F_DUMP_INTR` (dump interrupted by a concurrent change) isn't reported.
- Not every netlink type is covered.
- Routes are read only.
- Multipath (ECMP) routes aren't parsed: their next hops are skipped, so `gateway` and `oif` are `None`.

## Testing and benchmarks

```sh
cargo test                              # fixtures, live read-only kernel tests
cargo bench -p benches --bench parse    # criterion timings over captured replies
cargo bench -p benches --bench allocs   # heap allocations and arena bytes per case
```

Tests that write to the kernel run in a private network namespace by re-executing the test binary under `unshare -rn`; without unprivileged user namespaces they print why and pass.

## Performance comparison

Time and heap allocations to parse a link dump (`RTM_GETLINK`) replayed from captured kernel replies. 
Parsing only: no socket, no kernel time.

| Link dump | `netlink_arena` | [`nlrs`](https://crates.io/crates/nlrs) 0.2.5 | [`netlink-packet-route`](https://crates.io/crates/netlink-packet-route) 0.34 |
|---|---:|---:|---:|
| desktop, 3 interfaces (4.5 KB) | **425 ns** | 2.57 µs | 9.93 µs |
| switch, 61 interfaces (95 KB) | **7.48 µs** | 55.6 µs | 236 µs |
| allocations, switch dump | **6** | 306 (+248 reallocs) | 1,515 (+327 reallocs) |
| allocated bytes, switch dump | **32 KB** | 130 KB | 1.1 MB |

On the switch dump that is 7.4× faster than `nlrs` and 32× faster than `netlink-packet-route` 0.34, the parser `rtnetlink` 0.24 uses.

The comparison harness is in a separate repository that isn't published yet; this repository's benchmarks (`benches/`) time `netlink_arena` alone.

Measured on an AMD Ryzen 7 8745HS, x86_64 musl, rustc 1.96.1, `--release`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
