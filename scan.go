package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

type scanner struct {
	opts    *options
	targets []*Target
	reg     *Registry
	mdns    *mdnsInfo
	ssdp    *ssdpCollector

	mu    sync.Mutex
	notes []string
}

func newScanner(opts *options, targets []*Target) *scanner {
	reg := newRegistry(targets)
	return &scanner{opts: opts, targets: targets, reg: reg, mdns: newMDNSInfo(), ssdp: newSSDPCollector(reg)}
}

func (s *scanner) note(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.notes, msg) {
		s.notes = append(s.notes, msg)
	}
}

// run performs the whole scan: discovery on every network, with mDNS and SSDP
// listening alongside, then name resolution and optional port checks on
// everything found.
func (s *scanner) run(ctx context.Context) {
	// One mDNS and one SSDP client per local interface address. Every host is
	// queried directly as soon as it is first seen, so names are mostly in by
	// the time the sweep ends.
	mdnsBy := map[netip.Addr]*mdnsClient{}
	ssdpBy := map[netip.Addr]*ssdpClient{}
	if s.opts.resolve {
		for _, t := range s.targets {
			if !t.OnLink() || mdnsBy[t.LocalIP] != nil {
				continue
			}
			if c, err := newMDNSClient(t.LocalIP, s.mdns, s.reg); err == nil {
				mdnsBy[t.LocalIP] = c
			}
			if c, err := newSSDPClient(t.LocalIP, s.ssdp); err == nil {
				ssdpBy[t.LocalIP] = c
			}
		}
		s.reg.onNew = func(ip netip.Addr) {
			t := s.reg.targetFor(ip)
			if t == nil || !t.OnLink() {
				return
			}
			if c := mdnsBy[t.LocalIP]; c != nil {
				c.probe(ip)
			}
			if c := ssdpBy[t.LocalIP]; c != nil {
				c.probe(ip)
			}
		}
		for _, c := range mdnsBy {
			c.browse()
		}
		for _, c := range ssdpBy {
			c.search()
		}
	}
	for _, t := range s.targets {
		if t.OnLink() {
			s.reg.addSelf(t)
		}
	}

	var wg sync.WaitGroup
	for _, t := range s.targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.discover(ctx, t)
		}()
	}
	wg.Wait()

	var dnsNames, nbNames map[netip.Addr]string
	if ctx.Err() == nil {
		found := s.reg.IPs()
		var rw sync.WaitGroup
		do := func(f func()) {
			rw.Add(1)
			go func() { defer rw.Done(); f() }()
		}
		if s.opts.resolve {
			do(func() { dnsNames = reverseDNS(ctx, found, s.opts.timeout) })
			do(func() { nbNames = netbiosNames(ctx, found, s.opts.timeout) })
			do(func() {
				// Let late mDNS/SSDP answers arrive, then fetch UPnP descriptions.
				if sleepCtx(ctx, s.opts.timeout) {
					s.ssdp.describe(ctx, s.opts.timeout)
				}
			})
		}
		if len(s.opts.ports) > 0 {
			do(func() { portScan(ctx, found, s.opts.ports, s.opts.timeout, s.reg) })
		}
		rw.Wait()
	}
	for _, c := range mdnsBy {
		c.Close()
	}
	for _, c := range ssdpBy {
		c.Close()
	}

	s.mdns.apply(s.reg)
	s.ssdp.apply(s.reg)
	for src, names := range map[string]map[netip.Addr]string{"dns": dnsNames, "netbios": nbNames} {
		for ip, name := range names {
			s.reg.Update(ip, func(h *Host) { h.Names[src] = name })
		}
	}
	s.fillMACs()
}

func (s *scanner) discover(ctx context.Context, t *Target) {
	hosts := t.Hosts()
	if !t.OnLink() {
		s.routedDiscover(ctx, hosts)
		return
	}
	arp, err := openARP(t.Iface, t.LocalIP)
	if err != nil {
		if isPermission(err) {
			s.note("no raw-socket permission, so ARP scanning is off and results come from the kernel's ARP cache " +
				"(may miss or include stale devices). Run as root, or grant the binary the capability once with:\n" +
				"    sudo setcap cap_net_raw+ep \"$(command -v lanscan)\"")
		} else {
			s.note(fmt.Sprintf("%s: ARP scan unavailable (%v); using the kernel's ARP cache instead", t.Iface.Name, err))
		}
		s.fallbackDiscover(ctx, t, hosts)
		return
	}
	defer arp.Close()
	arp.scan(ctx, hosts, s.opts.timeout, func(ip netip.Addr, mac net.HardwareAddr) {
		if s.reg.Seen(ip, "arp") {
			s.reg.SetMAC(ip, mac)
		}
	})
	s.addNeighbors(t, nudReachable) // anything the kernel confirmed in the last few seconds
}

// fallbackDiscover finds hosts without raw sockets: datagrams make the kernel
// ARP for each address, and the replies are read from its neighbour table.
func (s *scanner) fallbackDiscover(ctx context.Context, t *Target, hosts []netip.Addr) {
	var wg sync.WaitGroup
	if p, err := openPinger(); err == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer p.Close()
			p.sweep(ctx, hosts, s.opts.timeout, func(ip netip.Addr) { s.reg.Seen(ip, "icmp") })
		}()
	}
	// Chunked so unanswered entries don't overflow the neighbour table.
	const chunk = 256
	wait := max(s.opts.timeout+500*time.Millisecond, 1500*time.Millisecond)
	for start := 0; start < len(hosts); start += chunk {
		udpTrigger(t.LocalIP, hosts[start:min(start+chunk, len(hosts))])
		if !sleepCtx(ctx, wait) {
			break
		}
		s.addNeighbors(t, nudReachable|nudStale|nudDelay|nudProbe)
	}
	wg.Wait()
}

// routedDiscover handles networks that are not directly attached, where ARP
// cannot reach: ping plus TCP connection attempts on common ports.
func (s *scanner) routedDiscover(ctx context.Context, hosts []netip.Addr) {
	var wg sync.WaitGroup
	if p, err := openPinger(); err == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer p.Close()
			p.sweep(ctx, hosts, s.opts.timeout, func(ip netip.Addr) { s.reg.Seen(ip, "icmp") })
		}()
	}
	tcpSweep(ctx, hosts, s.opts.timeout, func(ip netip.Addr) { s.reg.Seen(ip, "tcp") })
	wg.Wait()
}

func (s *scanner) addNeighbors(t *Target, states uint16) {
	ns, err := readNeighbors()
	if err != nil {
		return
	}
	for _, n := range ns {
		if n.ifindex != t.Iface.Index || n.state&states == 0 || !t.Prefix.Contains(n.ip) || isZeroMAC(n.mac) {
			continue
		}
		if s.reg.Seen(n.ip, "arp-cache") {
			s.reg.SetMAC(n.ip, n.mac)
		}
	}
}

// fillMACs takes hardware addresses for hosts found by other means (mDNS,
// SSDP, ...) from the kernel's neighbour table.
func (s *scanner) fillMACs() {
	ns, err := readNeighbors()
	if err != nil {
		return
	}
	for _, n := range ns {
		if n.state&(nudIncomplete|nudFailed|nudNoARP) != 0 || len(n.mac) != 6 || isZeroMAC(n.mac) {
			continue
		}
		for _, t := range s.targets {
			if t.OnLink() && t.Iface.Index == n.ifindex && t.Prefix.Contains(n.ip) {
				s.reg.SetMAC(n.ip, n.mac)
			}
		}
	}
}
