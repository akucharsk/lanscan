# lanscan

[![Release](https://img.shields.io/github/v/release/akucharsk/lanscan)](https://github.com/akucharsk/lanscan/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Find every device on your local network, with its vendor, hostname and model.
One static Linux binary with no dependencies.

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

## Install

Download the binary for your machine (`amd64`, `arm64` or `armv7`) from
[Releases](https://github.com/akucharsk/lanscan/releases), for example:

```sh
curl -sSL https://github.com/akucharsk/lanscan/releases/latest/download/lanscan_linux_amd64.tar.gz | tar xz lanscan
sudo install -m 0755 lanscan /usr/local/bin/
sudo setcap cap_net_raw+ep /usr/local/bin/lanscan
```

Or build from source with Go 1.24+:

```sh
git clone https://github.com/akucharsk/lanscan && cd lanscan
make && sudo make install
```

The `setcap` step lets lanscan send ARP requests without `sudo`, the same way
`ping` works. Without it lanscan still runs, but has to rely on the kernel's
ARP cache and may miss devices.

## Usage

```
lanscan                       scan every local network
lanscan -p                    also check common open ports
lanscan -v                    show how each device was found and its services
lanscan -i eth0 --json        scan one interface, print JSON
lanscan -q                    print IP addresses only
lanscan 10.0.0.0/24 10.0.1.7  scan specific networks or addresses
```

See `lanscan --help` for all options.

## How it works

- An **ARP sweep** of the subnet finds every IPv4 device, including ones that
  ignore ping.
- **mDNS/Bonjour**, **SSDP/UPnP**, **reverse DNS** and **NetBIOS** add
  hostnames, device names and models.
- An embedded copy of the **IEEE OUI registry** maps MAC addresses to vendors.
- Networks that aren't directly attached (over a VPN, say) are probed with
  ping and TCP instead.

lanscan currently supports Linux and IPv4 only.

## License

[MIT](LICENSE). Vendor names come from the IEEE Registration Authority's
public MAC address registry.
