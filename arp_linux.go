package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

const ethPARP = 0x0806

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// arpScanner broadcasts ARP who-has requests on one interface through an
// AF_PACKET socket and reports every host that answers. Every IPv4 device on
// the local segment must answer ARP, so this finds hosts that ignore ping and
// have no open ports. Opening the socket needs CAP_NET_RAW.
type arpScanner struct {
	fd  int
	ifc *net.Interface
	src netip.Addr
}

func openARP(ifc *net.Interface, src netip.Addr) (*arpScanner, error) {
	if len(ifc.HardwareAddr) != 6 {
		return nil, errors.New("interface has no Ethernet address")
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(ethPARP)))
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPARP), Ifindex: ifc.Index}); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := setRecvTimeout(fd, 100*time.Millisecond); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &arpScanner{fd: fd, ifc: ifc, src: src}, nil
}

func (s *arpScanner) Close() error { return syscall.Close(s.fd) }

func (s *arpScanner) request(dst netip.Addr) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:], 1)      // hardware type: Ethernet
	binary.BigEndian.PutUint16(b[2:], 0x0800) // protocol type: IPv4
	b[4], b[5] = 6, 4                         // address lengths
	binary.BigEndian.PutUint16(b[6:], 1)      // operation: request
	copy(b[8:14], s.ifc.HardwareAddr)
	src, dip := s.src.As4(), dst.As4()
	copy(b[14:18], src[:])
	copy(b[24:28], dip[:]) // target hardware address (18:24) stays zero
	return b
}

// parseARP extracts the sender of an ARP request or reply.
func parseARP(p []byte) (netip.Addr, net.HardwareAddr, bool) {
	if len(p) < 28 ||
		binary.BigEndian.Uint16(p[0:2]) != 1 ||
		binary.BigEndian.Uint16(p[2:4]) != 0x0800 ||
		p[4] != 6 || p[5] != 4 {
		return netip.Addr{}, nil, false
	}
	if op := binary.BigEndian.Uint16(p[6:8]); op != 1 && op != 2 {
		return netip.Addr{}, nil, false
	}
	ip := netip.AddrFrom4([4]byte(p[14:18]))
	if ip.IsUnspecified() {
		return netip.Addr{}, nil, false // ARP probe from a host still configuring
	}
	return ip, net.HardwareAddr(bytes.Clone(p[8:14])), true
}

// scan ARPs every host and calls found for each one that is heard from,
// including hosts that merely send their own ARP traffic meanwhile.
func (s *arpScanner) scan(ctx context.Context, hosts []netip.Addr, timeout time.Duration, found func(netip.Addr, net.HardwareAddr)) {
	var mu sync.Mutex
	heard := map[netip.Addr]bool{}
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
			n, _, err := syscall.Recvfrom(s.fd, buf, 0)
			if err != nil {
				if !isTemporary(err) {
					time.Sleep(10 * time.Millisecond)
				}
				continue
			}
			ip, mac, ok := parseARP(buf[:n])
			if !ok || ip == s.src || bytes.Equal(mac, s.ifc.HardwareAddr) {
				continue
			}
			mu.Lock()
			heard[ip] = true
			mu.Unlock()
			found(ip, mac)
		}
	}()

	bcast := &syscall.SockaddrLinklayer{
		Protocol: htons(ethPARP),
		Ifindex:  s.ifc.Index,
		Halen:    6,
		Addr:     [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}
	sweep(ctx, hosts, timeout,
		func(ip netip.Addr) { _ = syscall.Sendto(s.fd, s.request(ip), 0, bcast) },
		func(ip netip.Addr) bool { mu.Lock(); defer mu.Unlock(); return heard[ip] })
	close(stop)
	wg.Wait()
}

func setRecvTimeout(fd int, d time.Duration) error {
	tv := syscall.NsecToTimeval(d.Nanoseconds())
	return syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
}

func isTemporary(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR)
}

func isPermission(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
}
