package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// sweep sends a probe to every host, re-probes the ones that have not
// answered (three rounds in all), then waits up to timeout for late replies.
func sweep(ctx context.Context, hosts []netip.Addr, timeout time.Duration, send func(netip.Addr), answered func(netip.Addr) bool) {
	const rounds = 3
	gap := max(timeout/3, 200*time.Millisecond)
	pending := hosts
	for r := 0; r < rounds && len(pending) > 0; r++ {
		for i, ip := range pending {
			if ctx.Err() != nil {
				return
			}
			send(ip)
			if i%8 == 7 { // pace bursts so Wi-Fi links don't drop them
				time.Sleep(time.Millisecond)
			}
		}
		wait := gap
		if r == rounds-1 {
			wait = timeout
		}
		if !sleepCtx(ctx, wait) {
			return
		}
		var next []netip.Addr
		for _, ip := range pending {
			if !answered(ip) {
				next = append(next, ip)
			}
		}
		pending = next
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// udpTrigger sends one tiny datagram to each host. The datagram itself is
// irrelevant: sending it makes the kernel ARP for the address, and the
// answers land in the neighbour table, which needs no privileges to read.
//
// Each datagram waits in the kernel's unresolved-neighbour queue, charged to
// the sending socket's buffer, until ARP succeeds or gives up (~3s). A single
// socket fills up after a couple of hundred and blocks, so the datagrams are
// spread over short-lived sockets; closing one does not cancel its ARP requests.
func udpTrigger(local netip.Addr, hosts []netip.Addr) {
	const perSocket = 32
	for start := 0; start < len(hosts); start += perSocket {
		conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		for i, ip := range hosts[start:min(start+perSocket, len(hosts))] {
			_, _ = conn.WriteToUDPAddrPort([]byte{0}, netip.AddrPortFrom(ip, 9)) // discard port
			if i%8 == 7 {
				time.Sleep(time.Millisecond)
			}
		}
		conn.Close()
	}
}

// tcpConnect reports whether ip answered a TCP connection attempt on port at
// all (alive) and whether the port accepted it (open). A refused connection
// still proves the host exists.
func tcpConnect(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (alive, open bool) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, uint16(port)).String())
	if err == nil {
		c.Close()
		return true, true
	}
	return errors.Is(err, syscall.ECONNREFUSED), false
}

// Ports tried when looking for hosts on routed networks, where ARP is impossible.
var sweepPorts = []int{80, 443, 22, 445, 139, 3389, 8080, 62078}

func tcpSweep(ctx context.Context, hosts []netip.Addr, timeout time.Duration, found func(netip.Addr)) {
	var mu sync.Mutex
	alive := map[netip.Addr]bool{}
	sem := make(chan struct{}, 512)
	var wg sync.WaitGroup
	for _, port := range sweepPorts {
		for _, ip := range hosts {
			if ctx.Err() != nil {
				break
			}
			mu.Lock()
			done := alive[ip]
			mu.Unlock()
			if done {
				continue
			}
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				if ok, _ := tcpConnect(ctx, ip, port, timeout); ok {
					mu.Lock()
					first := !alive[ip]
					alive[ip] = true
					mu.Unlock()
					if first {
						found(ip)
					}
				}
			}()
		}
	}
	wg.Wait()
}

// commonPorts is what -p checks by default.
var commonPorts = []int{
	21, 22, 23, 53, 80, 139, 443, 445, 548, 554, 631, 1883, 3389,
	5000, 5900, 7000, 8008, 8009, 8080, 8443, 9100, 32400, 62078,
}

func portScan(ctx context.Context, ips []netip.Addr, ports []int, timeout time.Duration, reg *Registry) {
	sem := make(chan struct{}, 256)
	var wg sync.WaitGroup
	for _, ip := range ips {
		for _, port := range ports {
			if ctx.Err() != nil {
				break
			}
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				if _, open := tcpConnect(ctx, ip, port, timeout); open {
					reg.Update(ip, func(h *Host) { h.Ports = append(h.Ports, port) })
				}
			}()
		}
	}
	wg.Wait()
}

// parsePorts parses a list such as "22,80,443,8000-8010".
func parsePorts(s string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("invalid port or range %q", part)
		}
		for p := a; p <= b; p++ {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty port list")
	}
	return out, nil
}
