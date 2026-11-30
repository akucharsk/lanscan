package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

var icmpMagic = []byte("lanscan-probe")

// pinger sends ICMP echo requests. It uses an unprivileged ICMP datagram
// socket when net.ipv4.ping_group_range allows it, otherwise a raw socket
// (CAP_NET_RAW).
type pinger struct {
	fd  int
	raw bool
	id  uint16
}

func openPinger() (*pinger, error) {
	raw := false
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
		if err != nil {
			return nil, err
		}
		raw = true
	}
	if err := setRecvTimeout(fd, 100*time.Millisecond); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &pinger{fd: fd, raw: raw, id: uint16(os.Getpid())}, nil
}

func (p *pinger) Close() error { return syscall.Close(p.fd) }

func echoRequest(id, seq uint16) []byte {
	b := make([]byte, 8, 8+len(icmpMagic))
	b[0] = 8 // echo request
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	b = append(b, icmpMagic...)
	binary.BigEndian.PutUint16(b[2:], checksum(b))
	return b
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// sweep pings every host and calls found for each one that replies.
func (p *pinger) sweep(ctx context.Context, hosts []netip.Addr, timeout time.Duration, found func(netip.Addr)) {
	var mu sync.Mutex
	replied := map[netip.Addr]bool{}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 1500)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, from, err := syscall.Recvfrom(p.fd, buf, 0)
			if err != nil {
				if !isTemporary(err) {
					time.Sleep(10 * time.Millisecond)
				}
				continue
			}
			b := buf[:n]
			if p.raw { // raw sockets deliver the IP header too
				if n < 20 || n < int(b[0]&0x0f)*4 {
					continue
				}
				b = b[int(b[0]&0x0f)*4:]
			}
			if len(b) < 8+len(icmpMagic) || b[0] != 0 || !bytes.Equal(b[8:8+len(icmpMagic)], icmpMagic) {
				continue
			}
			// Datagram sockets get only their own replies; raw sockets see all of them.
			if p.raw && binary.BigEndian.Uint16(b[4:]) != p.id {
				continue
			}
			sa, ok := from.(*syscall.SockaddrInet4)
			if !ok {
				continue
			}
			ip := netip.AddrFrom4(sa.Addr)
			mu.Lock()
			replied[ip] = true
			mu.Unlock()
			found(ip)
		}
	}()

	var seq uint16
	sweep(ctx, hosts, timeout,
		func(ip netip.Addr) {
			seq++
			_ = syscall.Sendto(p.fd, echoRequest(p.id, seq), 0, &syscall.SockaddrInet4{Addr: ip.As4()})
		},
		func(ip netip.Addr) bool { mu.Lock(); defer mu.Unlock(); return replied[ip] })
	close(stop)
	wg.Wait()
}
