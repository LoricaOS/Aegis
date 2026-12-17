# Carrier, IPv4 and Wi-Fi association

The legacy interface is `eth0`. The registry assigns `eth0` through `eth3`
in registration order, even when drivers request identical names. Indexes
are stable for this boot only. An adapter can be the AX200 station.
Reporting carrier does not configure addresses or test reachability. The
OS network service owns address, metric and resolver policy.

## Syscall 500

`sys_netcfg` retains the existing operation numbers and record sizes.
Callers must treat the two new counters as wrapping hints, not durable
device identities or authority.

| Operation | Authority | Contract |
| --- | --- | --- |
| 0 | `NET_ADMIN` write | Set IPv4 address, mask, gateway in network byte order. |
| 1 | `NET_SOCKET` read | Copy the primary interface record. `ENODEV` is distinct from a disconnected interface. |
| 2 | `NET_SOCKET` read | Copy at most 24 cached Wi-Fi records; no scan. |
| 3 | `NET_ADMIN` write | Explicitly join a selected Wi-Fi network. |
| 4 | `NET_SOCKET` read | Foreground rescan. `EBUSY` while associated or another radio operation owns RX. |
| 5 | `NET_ADMIN` write | Disconnect the current association, passing its tag as `arg1`. |
| 6 | `NET_SOCKET` read | Copy one 28-byte adapter record to `arg1`; `arg2` is the one-based index, or zero for the preferred adapter. `arg3` must equal 28. |
| 7 | `NET_ADMIN` write | Apply one 28-byte record at `arg1`; `arg2` must be zero and `arg3` must equal 28. |
| 8 | `NET_SOCKET` read | Look up a nonzero IPv4 destination in `arg1` (network order). Returns a positive interface index or `EHOSTUNREACH`; no traffic. |

Operations 2–5 are x86-64 only. An unsupported operation returns `EINVAL`.

- **Op 1, 20 bytes:** MAC at 0–5, carrier at 6 (`0` unknown, `1` down,
  `2` up), generation at 7, IPv4/mask/gateway at 8, 12 and 16. Older
  kernels zeroed bytes 6–7. Compare generations only for the same
  adapter. The driver may observe loss and recovery between two up reads.
  An interruption between hardware samples can go unobserved.
- **Op 2, 37 bytes per row:** SSID[33], channel, security flag, connected
  flag, association tag. The former pad byte is zero for an unassociated
  row or legacy kernel. Each completed association advances the tag,
  skipping zero, including a rejoin to the same network.
- **Op 5:** pass the nonzero tag from the confirmed row. The driver checks
  it after claiming the radio. A changed association returns `ENOTCONN`
  without disconnecting its replacement. Zero only retries cleanup when
  already down. `ENODEV` means no initialized adapter, `EBUSY` means the
  operation did not acquire the radio, and `EIO` can mean local teardown
  succeeded but a firmware command did not. Read status again. A tag is
  not a capability and repeats after 255 associations.
- **Ops 6–7:** the op 1 record at offsets 0–19, a native `uint32_t` metric
  (1–65535, default 100) at 20, then four bytes: index (1–4), wireless
  station flag, preferred flag and zero. Index 1 means `eth0`. Missing
  indexes return `ENODEV`. The write matches index and MAC and checks the
  observed link generation and carrier for nonzero assignments (`EAGAIN`
  on a stale generation or down link). To withdraw, zero address, mask and
  gateway. A configured gateway must be distinct and on-link. The wireless
  and preferred flags are descriptive, never setters. Op 0 and 1 still
  target `eth0`, regardless of preferred route.

## IPv4 selection

Each registered device has its own IPv4 address, connected prefix, optional
default and metric. New traffic prefers an exact local address, then longest
matching prefix, then a default gateway. Ties prefer lower metric, then lower
index. An explicit source constrains selection. Off-link traffic with no
gateway fails without trying to resolve `0.0.0.0`. A down link is excluded
from wire routes. With no usable default, the preferred status row falls
back to a configured LAN, then a non-down interface, then any adapter.

TCP keeps the chosen device and local address, including for retransmission.
Active streams do not migrate to another LAN on failure. The loopback ring
stores device context per entry. IPv4 UDP `SO_BINDTODEVICE` (25) requires
`NET_ADMIN` write, a registered name and an unbound datagram socket. A
wildcard binding still conflicts with every binding on that port. Distinct
interface-bound sockets can use the same port, notably DHCP client port 68.
The ingress device is checked before datagram delivery. IPv6 link-local
and NDP remain on `eth0`. No forwarding, multipath or driver hot removal.

## Ownership and timing

`netdev_link_snapshot` and the 10 Hz timer sampler serialize state and
generation under `netdev_lock`. A driver's `link_state` must not sleep,
allocate, reenter the registry or wait for a device command. Devices with
asynchronous reports publish a cached value. Missing optional VirtIO
status or an unreadable register is unknown rather than down.

ARP keys include the interface, so two LANs can use the same gateway IP.
Carrier and address changes invalidate that interface's entries, including
pending ones. A primary carrier change also clears NDP.
Waiting tasks leave receive-ring consumption to the timer and device IRQ;
an evicted pending entry cancels the wait. RX may enter TCP with the
registry lock held, so an active open resolves the device *before* taking
`tcp_lock`. The pinned socket and its TCP slot must identify each other
before sending the first SYN. RX can finish the handshake before the send
returns; the syscall must not overwrite that result. SYN retransmissions
carry `snd_una`, not the already advanced `snd_nxt`.

The AX200 publishes up only after association and any required key exchange.
An explicit leave or reported loss closes local TX first. Firmware cleanup
is done in process context, not by waiting in the receive interrupt. The
prepared station can currently rejoin only its original BSSID and channel.
No scan, association or automatic reconnect is triggered by a status read.

## Checks

Run `python3 test/net_link_test.py`, `python3 test/carrier_sources_test.py`,
`python3 test/virtio_net_link_test.py`, `python3 test/vmxnet3_rx_test.py`
and `python3 test/iwl_ax200_test.py` for deterministic host fixtures.
`test/socket_uaccess_test.py` and `test/tcp_audit_test.py` cover early
completion, bound endpoints, source selection and SYN retries.
`test/net_security_test.py` checks wildcard and per-device port ownership.
Use LoricaOS `tools/test-network-routed.py` for two DHCP clients, forwarded
DNS, SNTP and HTTP, failover and metrics, and `tools/test-network.py` with
`--link-cycles 3 --transfers 3` both with and without `--start-down` for
the integrated guest. Register and firmware fixtures do not qualify hardware.
