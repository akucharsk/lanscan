# lanscan

Discover the devices on your local network from the command line.

```
$ lanscan
IP ADDRESS    MAC ADDRESS        VENDOR              HOSTNAME            DETAILS
192.168.1.1   50:c7:bf:12:34:56  TP-LINK             router.lan          gateway
192.168.1.10  18:cc:18:ab:cd:ef  Intel               laptop.local        this device
192.168.1.23  f4:f5:d8:11:22:33  Google              Chromecast.local    Living Room TV, Chromecast
192.168.1.40  b8:27:eb:44:55:66  Raspberry Pi Found… raspberrypi.local
192.168.1.61  7a:08:de:00:11:22  (random MAC)        iphone.lan

5 devices found on 192.168.1.0/24 on wlan0 in 2.6s
```

A single static Linux binary with no runtime dependencies.

## How it finds devices

| Technique | What it gives |
|---|---|
| ARP sweep of the whole subnet (raw `AF_PACKET` socket) | every IPv4 device on the segment, including ones that ignore ping and have no open ports |
| mDNS / DNS-SD (Bonjour, Avahi) | `.local` hostnames, device names ("Living Room TV"), models, service types |
| SSDP / UPnP | TVs, media players, routers, IoT; friendly name and model from the device description |
| Reverse DNS | DHCP hostnames that most home routers publish |
| NetBIOS node status | Windows / Samba machine names |
| IEEE OUI registry (embedded) | the hardware vendor behind each MAC address |
| TCP connect (`-p`) | which common ports are open |

Networks that are not directly attached (for example `lanscan 10.8.0.0/24` over a
VPN) can't be reached by ARP, so they are swept with ICMP echo and TCP connection
attempts instead.

### Privileges

ARP scanning needs `CAP_NET_RAW`. `make install` grants the installed binary
that one capability, the same way `ping` is installed, so a normal user can run
it without `sudo`. Without the capability, lanscan still runs but falls back to
reading the kernel's ARP cache after prompting it to resolve every address. That
is slower and can miss devices or list ones that have just left.

## Install

Requires Go 1.24+ to build.

```sh
make                # build ./lanscan
sudo make install   # copy to /usr/local/bin and grant CAP_NET_RAW
```

`sudo make uninstall` removes it. To install somewhere else: `make install PREFIX=$HOME/.local`.

## Usage

```
lanscan [options] [network ...]

  -i, --interface NAME   scan only the network on interface NAME
  -t, --timeout DUR      how long to wait for replies, e.g. 500ms, 2s (default 1s)
  -p, --ports            also check common TCP ports on each device found
      --port-list LIST   ports to check, e.g. 22,80,443,8000-8100 (implies -p)
  -n, --no-resolve       skip name lookups (mDNS, DNS, NetBIOS, UPnP)
  -j, --json             print results as JSON
  -q, --quiet            print only the IP addresses found, one per line
  -v, --verbose          also show how each device was found and its mDNS services
      --max-hosts N      largest network to scan as a whole (default 4096)
```

With no arguments every active LAN interface is scanned. Container and VM
bridges (`docker0`, `virbr0`, ...) and tunnels are skipped unless chosen with
`-i`. A subnet larger than `--max-hosts` is narrowed to the /24 around your own
address.

## Development

```sh
make test   # go vet + unit tests
make oui    # refresh the embedded vendor table from standards-oui.ieee.org
```
