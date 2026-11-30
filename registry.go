package main

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
)

// Host is everything learned about one device.
type Host struct {
	IP       netip.Addr
	MAC      net.HardwareAddr
	Vendor   string
	Iface    string
	Self     bool
	Gateway  bool
	Methods  map[string]bool   // how the device was seen: arp, icmp, tcp, mdns, ...
	Names    map[string]string // hostname by source: mdns, dns, netbios, local
	Friendly string            // human-chosen device name (mDNS instance / UPnP friendlyName)
	Model    string
	Services []string // mDNS service types, e.g. "googlecast"
	Ports    []int
	Server   string // SSDP SERVER header
}

// Hostname returns the best available hostname.
func (h *Host) Hostname() string {
	for _, src := range []string{"mdns", "dns", "netbios", "local"} {
		if n := h.Names[src]; n != "" {
			return n
		}
	}
	return ""
}

// Registry collects hosts from all the concurrently running probes.
type Registry struct {
	mu      sync.Mutex
	targets []*Target
	hosts   map[netip.Addr]*Host
	onNew   func(netip.Addr) // called (without the lock held) when a host is first seen
}

func newRegistry(targets []*Target) *Registry {
	return &Registry{targets: targets, hosts: map[netip.Addr]*Host{}}
}

func (r *Registry) targetFor(ip netip.Addr) *Target {
	for _, t := range r.targets {
		if t.Prefix.Contains(ip) {
			return t
		}
	}
	return nil
}

// Seen records that ip answered a probe of the given kind. Addresses outside
// the networks being scanned are ignored; the result says whether ip was kept.
func (r *Registry) Seen(ip netip.Addr, method string) bool {
	ip = ip.Unmap()
	t := r.targetFor(ip)
	if t == nil {
		return false
	}
	r.mu.Lock()
	h := r.hosts[ip]
	isNew := h == nil
	if isNew {
		h = &Host{IP: ip, Methods: map[string]bool{}, Names: map[string]string{}, Gateway: ip == t.Gateway}
		if t.Iface != nil {
			h.Iface = t.Iface.Name
		}
		r.hosts[ip] = h
	}
	h.Methods[method] = true
	onNew := r.onNew
	r.mu.Unlock()
	if isNew && onNew != nil {
		onNew(ip)
	}
	return true
}

// SetMAC records ip's hardware address unless one is already known.
func (r *Registry) SetMAC(ip netip.Addr, mac net.HardwareAddr) {
	r.Update(ip, func(h *Host) {
		if h.MAC == nil {
			h.MAC = mac
		}
	})
}

// Update runs fn on the host with address ip, if it has been seen.
func (r *Registry) Update(ip netip.Addr, fn func(*Host)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h := r.hosts[ip.Unmap()]; h != nil {
		fn(h)
	}
}

func (r *Registry) addSelf(t *Target) {
	r.Seen(t.LocalIP, "local")
	name, _ := os.Hostname()
	r.Update(t.LocalIP, func(h *Host) {
		h.Self = true
		if len(t.Iface.HardwareAddr) > 0 {
			h.MAC = t.Iface.HardwareAddr
		}
		if name != "" {
			h.Names["local"] = name
		}
	})
}

// IPs returns the addresses seen so far, sorted.
func (r *Registry) IPs() []netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]netip.Addr, 0, len(r.hosts))
	for ip := range r.hosts {
		out = append(out, ip)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// Hosts returns the finished host list, sorted by address.
func (r *Registry) Hosts() []*Host {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Host, 0, len(r.hosts))
	for _, h := range r.hosts {
		h.Vendor = lookupVendor(h.MAC)
		slices.Sort(h.Ports)
		h.Ports = slices.Compact(h.Ports)
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b *Host) int { return a.IP.Compare(b.IP) })
	return out
}
