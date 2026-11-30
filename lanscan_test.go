package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestHosts(t *testing.T) {
	tg := &Target{Prefix: netip.MustParsePrefix("192.168.1.0/24"), LocalIP: netip.MustParseAddr("192.168.1.12")}
	h := tg.Hosts()
	if len(h) != 253 || h[0] != netip.MustParseAddr("192.168.1.1") || h[len(h)-1] != netip.MustParseAddr("192.168.1.254") {
		t.Fatalf("got %d hosts, %v..%v", len(h), h[0], h[len(h)-1])
	}
	if slices.Contains(h, tg.LocalIP) {
		t.Error("own address included")
	}
	if n := len((&Target{Prefix: netip.MustParsePrefix("10.0.0.0/31")}).Hosts()); n != 2 {
		t.Errorf("/31: got %d hosts, want 2", n)
	}
	if n := len((&Target{Prefix: netip.MustParsePrefix("10.0.0.7/32")}).Hosts()); n != 1 {
		t.Errorf("/32: got %d hosts, want 1", n)
	}
}

func TestParseTarget(t *testing.T) {
	if p, err := parseTarget("192.168.1.77/24"); err != nil || p.String() != "192.168.1.0/24" {
		t.Errorf("got %v, %v", p, err)
	}
	if p, err := parseTarget("10.1.2.3"); err != nil || p.String() != "10.1.2.3/32" {
		t.Errorf("got %v, %v", p, err)
	}
	for _, bad := range []string{"fe80::1", "300.1.1.1", "10.0.0.0/33", "nope"} {
		if _, err := parseTarget(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestParsePorts(t *testing.T) {
	p, err := parsePorts("22, 80,8000-8002,80")
	if err != nil || !slices.Equal(p, []int{22, 80, 8000, 8001, 8002}) {
		t.Errorf("got %v, %v", p, err)
	}
	for _, bad := range []string{"", "0", "70000", "9-3", "x"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestARPRoundTrip(t *testing.T) {
	ifc := &net.Interface{HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}
	s := &arpScanner{ifc: ifc, src: netip.MustParseAddr("192.168.1.12")}
	pkt := s.request(netip.MustParseAddr("192.168.1.1"))
	ip, mac, ok := parseARP(pkt)
	if !ok || ip != s.src || mac.String() != "02:00:00:00:00:01" {
		t.Fatalf("got %v %v %v", ip, mac, ok)
	}
	binary.BigEndian.PutUint16(pkt[6:], 3) // RARP: ignored
	if _, _, ok := parseARP(pkt); ok {
		t.Error("accepted non-ARP operation")
	}
}

func TestChecksum(t *testing.T) {
	pkt := echoRequest(0x1234, 1)
	if checksum(pkt) != 0 {
		t.Error("echo request checksum does not verify")
	}
}

// buildResponse assembles an mDNS response using name compression.
func buildResponse() []byte {
	b := []byte{0, 0, 0x84, 0, 0, 0, 0, 3, 0, 0, 0, 0}
	// answer: _googlecast._tcp.local PTR "Living.Room TV._googlecast._tcp.local"
	svcOff := len(b)
	b = append(b, 11)
	b = append(b, "_googlecast"...)
	b = append(b, 4)
	b = append(b, "_tcp"...)
	b = append(b, 5)
	b = append(b, "local"...)
	b = append(b, 0)
	b = append(b, 0, 12, 0, 1, 0, 0, 0, 120)
	inst := append([]byte{14}, "Living.Room TV"...)
	inst = append(inst, 0xC0, byte(svcOff))
	b = binary.BigEndian.AppendUint16(b, uint16(len(inst)))
	instOff := len(b)
	b = append(b, inst...)
	// additional: SRV for the instance -> tv.local
	b = append(b, 0xC0, byte(instOff), 0, 33, 0x80, 1, 0, 0, 0, 120)
	srv := []byte{0, 0, 0, 0, 0x1F, 0x49, 2, 't', 'v', 0xC0, byte(svcOff + 17)} // "local" label
	b = binary.BigEndian.AppendUint16(b, uint16(len(srv)))
	hostOff := len(b) + 6
	b = append(b, srv...)
	// additional: A tv.local -> 192.168.1.50
	b = append(b, 0xC0, byte(hostOff), 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 50)
	return b
}

func TestDNSParse(t *testing.T) {
	m, err := parseDNS(buildResponse())
	if err != nil || !m.response || len(m.records) != 3 {
		t.Fatalf("parse: %v, %+v", err, m)
	}
	target, _, err := readDNSName(m.raw, m.records[0].off)
	if err != nil || !slices.Equal(target, []string{"Living.Room TV", "_googlecast", "_tcp", "local"}) {
		t.Fatalf("PTR target %q, %v", target, err)
	}
	host, _, err := readDNSName(m.raw, m.records[1].off+6)
	if err != nil || nameKey(host) != "tv.local" {
		t.Fatalf("SRV target %q, %v", host, err)
	}

	// Pointer loops must not hang.
	loop := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12}
	if m, _ := parseDNS(loop); m != nil && len(m.records) != 0 {
		t.Error("parsed a record from a pointer loop")
	}
}

func TestMDNSHandle(t *testing.T) {
	reg := newRegistry([]*Target{{Prefix: netip.MustParsePrefix("192.168.1.0/24")}})
	reg.Seen(netip.MustParseAddr("192.168.1.50"), "arp")
	info := newMDNSInfo()
	// handle sends follow-up queries (here: TXT); keep them on loopback.
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := &mdnsClient{conn: conn, info: info, reg: reg, asked: map[string]bool{}}
	m, _ := parseDNS(buildResponse())
	// TEST-NET-1 is unreachable from a loopback-bound socket, so nothing is sent.
	c.handle(m, netip.MustParseAddr("192.0.2.50"))
	if !c.asked["192.0.2.50|living.room tv._googlecast._tcp.local/16"] {
		t.Errorf("no TXT follow-up query; asked %v", c.asked)
	}
	info.apply(reg)
	h := reg.Hosts()[0]
	if h.Names["mdns"] != "tv.local" || h.Friendly != "Living.Room TV" || !slices.Equal(h.Services, []string{"googlecast"}) {
		t.Errorf("got names=%v friendly=%q services=%v", h.Names, h.Friendly, h.Services)
	}
}

func TestReverseName(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.12")
	if got, ok := parseReverseName(reverseName(ip)); !ok || got != ip {
		t.Errorf("round trip gave %v", got)
	}
}

func TestParseNBSTAT(t *testing.T) {
	p := []byte{0x4c, 0x53, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, 0x20}
	for range 32 {
		p = append(p, 'A')
	}
	p = append(p, 0, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0)
	p = append(p, 2) // two names
	p = append(p, "WORKGROUP      "...)
	p = append(p, 0x00, 0x84, 0x00) // group name: skipped
	p = append(p, "DESKTOP-ABC    "...)
	p = append(p, 0x00, 0x04, 0x00)
	if got := parseNBSTAT(p); got != "DESKTOP-ABC" {
		t.Errorf("got %q", got)
	}
	if got := parseNBSTAT(p[:20]); got != "" {
		t.Errorf("truncated packet gave %q", got)
	}
}

func TestLookupVendor(t *testing.T) {
	cases := map[string]string{
		"b8:27:eb:12:34:56": "Raspberry Pi Foundation",
		"f0:18:98:00:00:01": "Apple",
		"7a:11:22:33:44:55": "(random MAC)",
	}
	for mac, want := range cases {
		hw, _ := net.ParseMAC(mac)
		if got := lookupVendor(hw); got != want {
			t.Errorf("%s: got %q, want %q", mac, got, want)
		}
	}
}

func TestClean(t *testing.T) {
	if got := clean("evil\x1b[31mname‮\n", 0); got != "evil [31mname" {
		t.Errorf("got %q", got)
	}
	if got := clean("abcdefghij", 5); got != "abcd…" {
		t.Errorf("got %q", got)
	}
}

func TestParseArgs(t *testing.T) {
	o, err := parseArgs([]string{"10.0.0.0/24", "-j", "--timeout", "1.5", "-i", "eth0", "10.0.1.5"})
	if err != nil {
		t.Fatal(err)
	}
	if !o.json || o.iface != "eth0" || o.timeout.Seconds() != 1.5 || !slices.Equal(o.targets, []string{"10.0.0.0/24", "10.0.1.5"}) {
		t.Errorf("got %+v", o)
	}
	if _, err := parseArgs([]string{"-j", "-q"}); err == nil {
		t.Error("expected error for -j -q")
	}
}

func TestSSDPDescribe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<friendlyName>Living Room TV</friendlyName><manufacturer>LG Electronics</manufacturer><modelName>OLED55</modelName>
</device></root>`)
	}))
	defer srv.Close()
	reg := newRegistry([]*Target{{Prefix: netip.MustParsePrefix("127.0.0.0/8")}})
	coll := newSSDPCollector(reg)
	resp := "HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: " + srv.URL + "/desc.xml\r\nSERVER: Linux UPnP/1.0\r\n\r\n"
	hdr := parseSSDP([]byte(resp))
	if hdr == nil {
		t.Fatal("parseSSDP rejected a valid response")
	}
	coll.record(netip.MustParseAddr("127.0.0.1"), hdr)
	// A LOCATION pointing at a different host than the responder is not fetched.
	coll.record(netip.MustParseAddr("127.0.0.2"), map[string]string{"LOCATION": srv.URL + "/desc.xml"})
	coll.describe(context.Background(), time.Second)
	coll.apply(reg)
	hosts := reg.Hosts()
	if len(hosts) != 2 {
		t.Fatalf("got %d hosts", len(hosts))
	}
	if h := hosts[0]; h.Friendly != "Living Room TV" || h.Model != "LG Electronics OLED55" || h.Server != "Linux UPnP/1.0" {
		t.Errorf("got friendly=%q model=%q server=%q", h.Friendly, h.Model, h.Server)
	}
	if h := hosts[1]; h.Friendly != "" {
		t.Errorf("fetched a description from another host: %q", h.Friendly)
	}
	if parseSSDP([]byte("NOTIFY * HTTP/1.1\r\n\r\n")) != nil {
		t.Error("accepted a non-response")
	}
}
