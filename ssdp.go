package main

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// SSDP / UPnP discovery: smart TVs, media players, routers, printers and
// many IoT devices answer an M-SEARCH, and their description XML usually
// carries a friendly name and model.

//
// As with mDNS, answers to the multicast M-SEARCH arrive from addresses we
// never sent to and are dropped by host firewalls, so each discovered host is
// also sent a unicast M-SEARCH (UPnP 1.1), whose reply usually gets through.

var ssdpGroup = netip.MustParseAddrPort("239.255.255.250:1900")

func mSearch(host string, multicast bool) []byte {
	mx := ""
	if multicast {
		mx = "MX: 1\r\n" // response delay window; not used for unicast searches
	}
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: " + host + "\r\n" +
		"MAN: \"ssdp:discover\"\r\n" + mx +
		"ST: ssdp:all\r\n" +
		"USER-AGENT: lanscan UPnP/1.1\r\n\r\n")
}

type upnpDevice struct {
	server       string
	location     string
	rootLocation bool
	friendly     string
	manufacturer string
	model        string
}

type ssdpCollector struct {
	mu   sync.Mutex
	reg  *Registry
	devs map[netip.Addr]*upnpDevice
}

func newSSDPCollector(reg *Registry) *ssdpCollector {
	return &ssdpCollector{reg: reg, devs: map[netip.Addr]*upnpDevice{}}
}

func (s *ssdpCollector) record(ip netip.Addr, hdr map[string]string) {
	if !s.reg.Seen(ip, "ssdp") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devs[ip]
	if d == nil {
		d = &upnpDevice{}
		s.devs[ip] = d
	}
	if d.server == "" {
		d.server = hdr["SERVER"]
	}
	isRoot := strings.EqualFold(hdr["ST"], "upnp:rootdevice")
	if loc := hdr["LOCATION"]; loc != "" && (d.location == "" || (isRoot && !d.rootLocation)) {
		d.location, d.rootLocation = loc, isRoot
	}
}

// ssdpClient sends M-SEARCHes from one interface address and feeds the
// answers to the collector until closed.
type ssdpClient struct {
	conn *net.UDPConn
	coll *ssdpCollector
}

func newSSDPClient(local netip.Addr, coll *ssdpCollector) (*ssdpClient, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return nil, err
	}
	c := &ssdpClient{conn: conn, coll: coll}
	go c.readLoop()
	return c, nil
}

func (c *ssdpClient) Close() { c.conn.Close() }

// search multicasts an M-SEARCH to the whole link, twice.
func (c *ssdpClient) search() {
	msg := mSearch(ssdpGroup.String(), true)
	_, _ = c.conn.WriteToUDPAddrPort(msg, ssdpGroup)
	time.AfterFunc(300*time.Millisecond, func() { _, _ = c.conn.WriteToUDPAddrPort(msg, ssdpGroup) })
}

// probe sends a unicast M-SEARCH to one host.
func (c *ssdpClient) probe(ip netip.Addr) {
	dst := netip.AddrPortFrom(ip, 1900)
	_, _ = c.conn.WriteToUDPAddrPort(mSearch(dst.String(), false), dst)
}

func (c *ssdpClient) readLoop() {
	buf := make([]byte, 4096)
	for {
		n, src, err := c.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if hdr := parseSSDP(buf[:n]); hdr != nil {
			c.coll.record(src.Addr().Unmap(), hdr)
		}
	}
}

func parseSSDP(b []byte) map[string]string {
	lines := strings.Split(string(b), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "HTTP/1.") || !strings.Contains(lines[0], " 200") {
		return nil
	}
	hdr := map[string]string{}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), ":")
		if ok {
			hdr[strings.ToUpper(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return hdr
}

type upnpRoot struct {
	Device struct {
		FriendlyName string `xml:"friendlyName"`
		Manufacturer string `xml:"manufacturer"`
		ModelName    string `xml:"modelName"`
	} `xml:"device"`
}

// describe fetches each device's description XML. Only URLs pointing back at
// the device that answered are followed.
func (s *ssdpCollector) describe(ctx context.Context, timeout time.Duration) {
	client := &http.Client{
		Timeout:       timeout,
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	s.mu.Lock()
	devs := make(map[netip.Addr]*upnpDevice, len(s.devs))
	for ip, d := range s.devs {
		devs[ip] = d
	}
	s.mu.Unlock()

	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for ip, d := range devs {
		u, err := url.Parse(d.location)
		if err != nil || u.Scheme != "http" {
			continue
		}
		if a, err := netip.ParseAddr(u.Hostname()); err != nil || a.Unmap() != ip {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return
			}
			dec := xml.NewDecoder(io.LimitReader(resp.Body, 256<<10))
			dec.Strict = false
			dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
			var root upnpRoot
			if dec.Decode(&root) != nil {
				return
			}
			s.mu.Lock()
			d.friendly = strings.TrimSpace(root.Device.FriendlyName)
			d.manufacturer = strings.TrimSpace(root.Device.Manufacturer)
			d.model = strings.TrimSpace(root.Device.ModelName)
			s.mu.Unlock()
		}()
	}
	wg.Wait()
}

func (s *ssdpCollector) apply(reg *Registry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ip, d := range s.devs {
		model := d.model
		if d.manufacturer != "" && !strings.HasPrefix(strings.ToLower(model), strings.ToLower(d.manufacturer)) {
			model = strings.TrimSpace(d.manufacturer + " " + model)
		}
		reg.Update(ip, func(h *Host) {
			h.Server = d.server
			if h.Friendly == "" {
				h.Friendly = d.friendly
			}
			if h.Model == "" {
				h.Model = model
			}
		})
	}
}
