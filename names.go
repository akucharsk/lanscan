package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// reverseDNS looks up PTR records through the system resolver. Home routers
// usually answer these with the names devices gave in their DHCP requests.
func reverseDNS(ctx context.Context, ips []netip.Addr, timeout time.Duration) map[netip.Addr]string {
	var mu sync.Mutex
	out := map[netip.Addr]string{}
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			names, err := net.DefaultResolver.LookupAddr(cctx, ip.String())
			if err != nil {
				return
			}
			for _, n := range names {
				n = strings.TrimSuffix(n, ".")
				// systemd-resolved synthesises "_gateway" and "_outbound"; skip them.
				if n == "" || n == ip.String() || strings.HasPrefix(n, "_") {
					continue
				}
				mu.Lock()
				out[ip] = n
				mu.Unlock()
				return
			}
		}()
	}
	wg.Wait()
	return out
}

// nbstatQuery is a NetBIOS node-status request for the wildcard name "*".
func nbstatQuery() []byte {
	b := []byte{0x4c, 0x53, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x20}
	var name [16]byte
	name[0] = '*'
	for _, c := range name {
		b = append(b, 'A'+c>>4, 'A'+c&0x0f)
	}
	return append(b, 0x00, 0x00, 0x21, 0x00, 0x01) // end of name, type NBSTAT, class IN
}

// parseNBSTAT returns the workstation name from a node-status response.
func parseNBSTAT(p []byte) string {
	if len(p) < 12 || p[2]&0x80 == 0 || binary.BigEndian.Uint16(p[6:8]) == 0 {
		return ""
	}
	off := 12
	for off < len(p) { // skip the answer's name
		l := int(p[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 == 0xC0 {
			off += 2
			break
		}
		off += 1 + l
	}
	off += 10 // type, class, TTL, data length
	if off >= len(p) {
		return ""
	}
	count := int(p[off])
	off++
	for i := 0; i < count && off+18 <= len(p); i++ {
		name := strings.TrimRight(string(p[off:off+15]), " \x00")
		suffix := p[off+15]
		flags := binary.BigEndian.Uint16(p[off+16:])
		off += 18
		if suffix == 0x00 && flags&0x8000 == 0 && name != "" { // unique workstation name
			return name
		}
	}
	return ""
}

// netbiosNames asks each host for its NetBIOS name (Windows, Samba, many NAS boxes).
func netbiosNames(ctx context.Context, ips []netip.Addr, wait time.Duration) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return out
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	q := nbstatQuery()
	for i, ip := range ips {
		_, _ = conn.WriteToUDPAddrPort(q, netip.AddrPortFrom(ip, 137))
		if i%8 == 7 {
			time.Sleep(time.Millisecond)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return out
		}
		if name := parseNBSTAT(buf[:n]); name != "" {
			out[src.Addr().Unmap()] = name
		}
	}
}
