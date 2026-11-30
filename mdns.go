package main

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// mDNS / DNS-SD (Bonjour, Avahi) discovery. Queries go out from an ephemeral
// port, which makes responders answer with unicast "legacy" responses that
// come straight back to our socket.
//
// Answers to a *multicast* query come from addresses we never sent to, so a
// host firewall (ufw, firewalld) drops them as unsolicited. Every discovered
// host is therefore also queried directly by unicast, and follow-up queries go
// to whoever answered; those replies match connection tracking and get through.

var mdnsGroup = netip.MustParseAddr("224.0.0.251")

const mdnsPort = 5353

type mdnsInstance struct {
	labels  []string          // full instance name
	name    string            // user-visible part, e.g. "Living Room TV"
	service string            // e.g. "_googlecast._tcp.local"
	host    []string          // SRV target host
	txt     map[string]string // nil until a TXT record arrives
}

// mdnsInfo accumulates answers from all interfaces.
type mdnsInfo struct {
	mu        sync.Mutex
	hostAddrs map[string]map[netip.Addr]bool // host name key -> A records
	hostNames map[string]string              // host name key -> name as published
	addrHost  map[netip.Addr]string          // reverse (PTR) answers
	instances map[string]*mdnsInstance
}

func newMDNSInfo() *mdnsInfo {
	return &mdnsInfo{
		hostAddrs: map[string]map[netip.Addr]bool{},
		hostNames: map[string]string{},
		addrHost:  map[netip.Addr]string{},
		instances: map[string]*mdnsInstance{},
	}
}

// instance returns the service instance named by labels, creating it if
// needed, or nil if labels do not look like <name>.<_svc>.<_tcp|_udp>.<domain>.
func (info *mdnsInfo) instance(labels []string) *mdnsInstance {
	n := len(labels)
	if n < 4 || !strings.HasPrefix(labels[1], "_") {
		return nil
	}
	if proto := strings.ToLower(labels[n-2]); proto != "_tcp" && proto != "_udp" {
		return nil
	}
	key := nameKey(labels)
	inst := info.instances[key]
	if inst == nil {
		inst = &mdnsInstance{labels: slices.Clone(labels), name: labels[0], service: nameKey(labels[1:])}
		info.instances[key] = inst
	}
	return inst
}

type mdnsClient struct {
	conn  *net.UDPConn
	info  *mdnsInfo
	reg   *Registry
	mu    sync.Mutex
	asked map[string]bool
}

func newMDNSClient(local netip.Addr, info *mdnsInfo, reg *Registry) (*mdnsClient, error) {
	// Binding to the interface address also selects that interface for multicast.
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return nil, err
	}
	c := &mdnsClient{conn: conn, info: info, reg: reg, asked: map[string]bool{}}
	go c.readLoop()
	return c, nil
}

func (c *mdnsClient) Close() { c.conn.Close() }

func (c *mdnsClient) send(dst netip.Addr, q dnsQuestion) {
	_, _ = c.conn.WriteToUDPAddrPort(buildDNSQuery(0, q), netip.AddrPortFrom(dst, mdnsPort))
}

// ask sends a query to dst unless the same one was already sent there.
func (c *mdnsClient) ask(dst netip.Addr, q dnsQuestion) {
	key := dst.String() + "|" + nameKey(q.name) + "/" + strconv.Itoa(int(q.qtype))
	c.mu.Lock()
	dup := c.asked[key]
	c.asked[key] = true
	c.mu.Unlock()
	if !dup {
		c.send(dst, q)
	}
}

var servicesQuestion = dnsQuestion{splitName("_services._dns-sd._udp.local"), dnsTypePTR}

// browse multicasts a service-type enumeration to the whole link; answers
// trigger follow-up queries for instances, their hosts and addresses.
func (c *mdnsClient) browse() {
	c.send(mdnsGroup, servicesQuestion)
	time.AfterFunc(400*time.Millisecond, func() { c.send(mdnsGroup, servicesQuestion) })
}

// probe asks one host directly for its .local name and its service types.
func (c *mdnsClient) probe(ip netip.Addr) {
	c.ask(ip, dnsQuestion{splitName(reverseName(ip)), dnsTypePTR})
	c.ask(ip, servicesQuestion)
}

func (c *mdnsClient) readLoop() {
	buf := make([]byte, 9000)
	for {
		n, src, err := c.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		m, err := parseDNS(buf[:n])
		if err != nil || !m.response {
			continue
		}
		ip := src.Addr().Unmap()
		c.reg.Seen(ip, "mdns")
		c.handle(m, ip)
	}
}

// handle records the answers in m and sends any follow-up queries to src,
// the responder they came from.
func (c *mdnsClient) handle(m *dnsMessage, src netip.Addr) {
	info := c.info
	var follow []dnsQuestion
	touched := map[*mdnsInstance]bool{}

	info.mu.Lock()
	for _, rr := range m.records {
		switch rr.rtype {
		case dnsTypeA:
			if len(rr.data) != 4 || len(rr.name) == 0 {
				continue
			}
			k := nameKey(rr.name)
			if info.hostAddrs[k] == nil {
				info.hostAddrs[k] = map[netip.Addr]bool{}
			}
			info.hostAddrs[k][netip.AddrFrom4([4]byte(rr.data))] = true
			info.hostNames[k] = strings.Join(rr.name, ".")
		case dnsTypePTR:
			target, _, err := readDNSName(m.raw, rr.off)
			if err != nil || len(target) == 0 {
				continue
			}
			owner := nameKey(rr.name)
			switch {
			case owner == "_services._dns-sd._udp.local":
				follow = append(follow, dnsQuestion{target, dnsTypePTR})
			case strings.HasSuffix(owner, ".in-addr.arpa"):
				if ip, ok := parseReverseName(owner); ok {
					info.addrHost[ip] = strings.Join(target, ".")
				}
			default:
				if inst := info.instance(target); inst != nil {
					touched[inst] = true
				}
			}
		case dnsTypeSRV:
			if len(rr.data) < 7 {
				continue
			}
			target, _, err := readDNSName(m.raw, rr.off+6)
			if inst := info.instance(rr.name); inst != nil && err == nil && len(target) > 0 {
				inst.host = target
				touched[inst] = true
			}
		case dnsTypeTXT:
			if inst := info.instance(rr.name); inst != nil {
				inst.txt = parseTXT(rr.data)
				touched[inst] = true
			}
		}
	}
	// Ask for whatever the responder did not volunteer in its additional records.
	for inst := range touched {
		if inst.host == nil {
			follow = append(follow, dnsQuestion{inst.labels, dnsTypeSRV})
		} else if info.hostAddrs[nameKey(inst.host)] == nil {
			follow = append(follow, dnsQuestion{inst.host, dnsTypeA})
		}
		if inst.txt == nil {
			follow = append(follow, dnsQuestion{inst.labels, dnsTypeTXT})
		}
	}
	info.mu.Unlock()

	for _, q := range follow {
		c.ask(src, q)
	}
}

func reverseName(ip netip.Addr) string {
	b := ip.As4()
	return strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." +
		strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[0])) + ".in-addr.arpa"
}

func parseReverseName(name string) (netip.Addr, bool) {
	parts := strings.Split(strings.TrimSuffix(name, ".in-addr.arpa"), ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0])
	return ip, err == nil && ip.Is4()
}

// apply copies names, services and models into the registry.
func (info *mdnsInfo) apply(reg *Registry) {
	info.mu.Lock()
	defer info.mu.Unlock()

	hostKeys := make([]string, 0, len(info.hostAddrs))
	for k := range info.hostAddrs {
		hostKeys = append(hostKeys, k)
	}
	slices.Sort(hostKeys)
	for _, k := range hostKeys {
		for ip := range info.hostAddrs[k] {
			name := info.hostNames[k]
			reg.Update(ip, func(h *Host) {
				if h.Names["mdns"] == "" {
					h.Names["mdns"] = name
				}
			})
		}
	}
	for ip, name := range info.addrHost { // a reverse answer is authoritative
		reg.Update(ip, func(h *Host) { h.Names["mdns"] = name })
	}

	addrsOf := func(host []string) []netip.Addr {
		k := nameKey(host)
		var out []netip.Addr
		for ip := range info.hostAddrs[k] {
			out = append(out, ip)
		}
		for ip, name := range info.addrHost {
			if strings.EqualFold(strings.TrimSuffix(name, "."), strings.Join(host, ".")) && !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
		return out
	}
	perHost := map[netip.Addr][]*mdnsInstance{}
	for _, inst := range info.instances {
		if inst.host == nil {
			continue
		}
		for _, ip := range addrsOf(inst.host) {
			perHost[ip] = append(perHost[ip], inst)
		}
	}
	for ip, insts := range perHost {
		friendly, model, services := describeInstances(insts)
		reg.Update(ip, func(h *Host) {
			h.Services = services
			if friendly != "" {
				h.Friendly = friendly
			}
			if model != "" {
				h.Model = model
			}
		})
	}
}

// Services whose instance names make the best device names, best first.
var servicePriority = map[string]int{
	"googlecast": 1, "airplay": 2, "raop": 3, "device-info": 4, "ipp": 5, "ipps": 5,
	"printer": 6, "pdl-datastream": 6, "hap": 7, "spotify-connect": 8, "companion-link": 9,
	"smb": 10, "afpovertcp": 10,
}

// Services whose instance names are not useful device names.
var serviceNoName = map[string]bool{"sleep-proxy": true, "workstation": true, "ssh": true, "sftp-ssh": true}

func shortService(s string) string {
	first, _, _ := strings.Cut(s, ".")
	return strings.TrimPrefix(first, "_")
}

func describeInstances(insts []*mdnsInstance) (friendly, model string, services []string) {
	rank := func(in *mdnsInstance) int {
		if p, ok := servicePriority[shortService(in.service)]; ok {
			return p
		}
		return 50
	}
	slices.SortFunc(insts, func(a, b *mdnsInstance) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Compare(a.name, b.name)
	})
	for _, in := range insts {
		svc := shortService(in.service)
		if !slices.Contains(services, svc) {
			services = append(services, svc)
		}
		if friendly == "" && !serviceNoName[svc] {
			switch {
			case in.txt["fn"] != "": // Google Cast friendly name
				friendly = in.txt["fn"]
			case svc == "raop": // "AABBCCDDEEFF@Living Room"
				_, after, found := strings.Cut(in.name, "@")
				if found {
					friendly = after
				} else {
					friendly = in.name
				}
			default:
				friendly = in.name
			}
		}
		if model == "" {
			for _, k := range []string{"md", "model", "am", "ty", "product", "usb_mdl"} {
				if v := strings.Trim(in.txt[k], "() "); v != "" {
					model = v
					break
				}
			}
		}
	}
	slices.Sort(services)
	return friendly, model, services
}
