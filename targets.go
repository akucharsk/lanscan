package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Target is one IPv4 network to scan.
type Target struct {
	Iface   *net.Interface // interface the network is attached to; nil for a routed network
	LocalIP netip.Addr     // our address on Iface
	Prefix  netip.Prefix   // network to sweep
	Gateway netip.Addr     // default gateway, if it is inside Prefix
}

// OnLink reports whether the network is directly attached, so ARP can be used.
func (t *Target) OnLink() bool { return t.Iface != nil }

func (t *Target) String() string {
	if t.OnLink() {
		return fmt.Sprintf("%s on %s", t.Prefix, t.Iface.Name)
	}
	return t.Prefix.String()
}

// Hosts lists the addresses to probe: every host address in the network
// except our own (network and broadcast addresses are skipped for /30 and larger).
func (t *Target) Hosts() []netip.Addr {
	p := t.Prefix.Masked()
	size := prefixSize(p)
	out := make([]netip.Addr, 0, size)
	a := p.Addr()
	for i := uint64(0); i < size; i++ {
		edge := p.Bits() <= 30 && (i == 0 || i == size-1)
		if !edge && a != t.LocalIP {
			out = append(out, a)
		}
		a = a.Next()
	}
	return out
}

func prefixSize(p netip.Prefix) uint64 { return 1 << (32 - p.Bits()) }

// Interfaces whose names start with these are container/VM bridges or tunnels
// and are skipped unless named explicitly with -i.
var virtualPrefixes = []string{
	"docker", "br-", "veth", "virbr", "vnet", "lxc", "lxd", "cni", "flannel", "cali",
	"vmnet", "vboxnet", "podman", "kube", "tun", "tap", "wg", "zt", "tailscale",
}

func isVirtual(name string) bool {
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// localNetworks returns every IPv4 network on an up, non-loopback interface.
func localNetworks() ([]*Target, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	gws := defaultGateways()
	var out []*Target
	for i := range ifaces {
		ifc := &ifaces[i]
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipn.IP.To4()
			ones, bits := ipn.Mask.Size()
			if ip4 == nil || bits != 32 {
				continue
			}
			addr := netip.AddrFrom4([4]byte(ip4))
			t := &Target{Iface: ifc, LocalIP: addr, Prefix: netip.PrefixFrom(addr, ones).Masked()}
			if gw, ok := gws[ifc.Name]; ok && t.Prefix.Contains(gw) {
				t.Gateway = gw
			}
			out = append(out, t)
		}
	}
	return out, nil
}

// defaultGateways maps interface name to its default gateway, from /proc/net/route.
func defaultGateways() map[string]netip.Addr {
	gws := map[string]netip.Addr{}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return gws
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || fields[1] != "00000000" {
			continue
		}
		v, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		// The kernel prints the network-order address as a host-order integer.
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		if _, seen := gws[fields[0]]; !seen {
			gws[fields[0]] = netip.AddrFrom4(b)
		}
	}
	return gws
}

func parseTarget(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid network %q", s)
		}
		if !p.Addr().Is4() {
			return netip.Prefix{}, fmt.Errorf("%s: only IPv4 networks are supported", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid address or network %q", s)
	}
	if !a.Is4() {
		return netip.Prefix{}, fmt.Errorf("%s: only IPv4 addresses are supported", s)
	}
	return netip.PrefixFrom(a, 32), nil
}

// resolveTargets works out which networks to scan from the command line.
// It returns warnings for adjustments the user should know about.
func resolveTargets(opts *options) ([]*Target, []string, error) {
	local, err := localNetworks()
	if err != nil {
		return nil, nil, fmt.Errorf("listing network interfaces: %w", err)
	}
	if opts.iface != "" {
		if err := checkInterface(opts.iface, local); err != nil {
			return nil, nil, err
		}
	}

	var out []*Target
	var warns []string
	seen := map[netip.Prefix]bool{}

	if len(opts.targets) > 0 {
		for _, s := range opts.targets {
			p, err := parseTarget(s)
			if err != nil {
				return nil, nil, err
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			if prefixSize(p) > uint64(opts.maxHosts) {
				return nil, nil, fmt.Errorf("%s has %d addresses, more than --max-hosts %d", p, prefixSize(p), opts.maxHosts)
			}
			t := &Target{Prefix: p}
			for _, l := range local {
				if opts.iface != "" && l.Iface.Name != opts.iface {
					continue
				}
				if l.Prefix.Contains(p.Addr()) && l.Prefix.Bits() <= p.Bits() {
					t.Iface, t.LocalIP = l.Iface, l.LocalIP
					if p.Contains(l.Gateway) {
						t.Gateway = l.Gateway
					}
					break
				}
			}
			if opts.iface != "" && t.Iface == nil {
				return nil, nil, fmt.Errorf("%s is not on interface %s", p, opts.iface)
			}
			out = append(out, t)
		}
		return out, warns, nil
	}

	for _, l := range local {
		if opts.iface != "" {
			if l.Iface.Name != opts.iface {
				continue
			}
		} else if isVirtual(l.Iface.Name) ||
			l.Iface.Flags&net.FlagBroadcast == 0 ||
			l.Iface.Flags&net.FlagRunning == 0 ||
			l.LocalIP.IsLinkLocalUnicast() {
			continue
		}
		if seen[l.Prefix] {
			continue
		}
		seen[l.Prefix] = true
		if prefixSize(l.Prefix) > uint64(opts.maxHosts) {
			narrowed := netip.PrefixFrom(l.LocalIP, 24).Masked()
			warns = append(warns, fmt.Sprintf("%s: %s has %d addresses; scanning only %s (pass a network or raise --max-hosts to scan more)",
				l.Iface.Name, l.Prefix, prefixSize(l.Prefix), narrowed))
			l.Prefix = narrowed
			if !l.Prefix.Contains(l.Gateway) {
				l.Gateway = netip.Addr{}
			}
		}
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil, nil, errors.New("no active network interface with an IPv4 address found (use -i to pick one)")
	}
	return out, warns, nil
}

func checkInterface(name string, local []*Target) error {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("no such interface %q", name)
	}
	if ifc.Flags&net.FlagUp == 0 {
		return fmt.Errorf("interface %s is down", name)
	}
	if ifc.Flags&net.FlagLoopback != 0 {
		return fmt.Errorf("interface %s is a loopback interface", name)
	}
	for _, l := range local {
		if l.Iface.Name == name {
			return nil
		}
	}
	return fmt.Errorf("interface %s has no IPv4 address", name)
}
