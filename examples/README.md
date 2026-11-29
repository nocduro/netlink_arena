# Examples

## Read only, no root

Run with `cargo run --example <example>`, e.g. `cargo run --example interfaces`.

- `interfaces.rs`: list interfaces with their state, MTU and MAC. Start here.
- `interfaces_short.rs`: the same without comments, as you'd write it.
- `link_by_name.rs`: one interface by name: state, MAC, kind, counters.
- `speeds.rs`: current, supported and advertised speeds from ethtool.
- `addresses.rs`: every interface with its IP addresses.
- `routes.rs`: the main routing table, like `ip route`.
- `neighbours.rs`: the ARP / NDP table, like `ip neigh`.
- `throughput.rs`: per-interface rx/tx rate from the byte counters.
- `merge_by_index.rs`: join links, link modes and bridge VLANs by index.
- `custom_parser.rs`: parse a reply into your own type.

## Write to kernel

Requires `CAP_NET_ADMIN` or root. Run it in a new network namespace so it
doesn't touch your machine's network; `unshare -rn` makes one without root:

```sh
cargo build --example bridge_setup
unshare -rn target/debug/examples/bridge_setup
```

- `bridge_setup.rs`: create a VLAN-aware bridge, read it back, remove it.

## Capturing test fixtures

These read from the kernel without root, but write the raw replies into
`testdata/`, overwriting any fixture with the same name. The tests expect
the fixtures that are checked in, so only run these to add new ones.

- `capture.rs`: run `cargo run --example capture -- <prefix>` to save
  `testdata/<prefix>_*.fixture` files: the link dump, bridge VLAN dump,
  ethtool link mode dump, devlink port dump and the ethtool genetlink
  family lookup.
- `capture_single.rs`: save one interface's link and link modes as
  `testdata/link_single_<arg>.fixture` and
  `testdata/ethtool_linkmodes_single_<arg>.fixture`, where `<arg>` is an
  index or name. The tests read these with a `desktop_` prefix, so rename
  them to match.
