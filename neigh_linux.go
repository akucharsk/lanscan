package main

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
)

// Neighbour (ARP cache) entry states, from linux/neighbour.h.
const (
	nudIncomplete = 0x01
	nudReachable  = 0x02
	nudStale      = 0x04
	nudDelay      = 0x08
	nudProbe      = 0x10
	nudFailed     = 0x20
	nudNoARP      = 0x40
	nudPermanent  = 0x80
)

type neighbor struct {
	ifindex int
	ip      netip.Addr
	mac     net.HardwareAddr
	state   uint16
}

// readNeighbors dumps the kernel's IPv4 neighbour table over rtnetlink.
// Unlike raw ARP this needs no privileges.
func readNeighbors() ([]neighbor, error) {
	b, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_INET)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, err
	}
	var out []neighbor
	for _, m := range msgs {
		// struct ndmsg: family u8, pad u8, pad u16, ifindex s32, state u16, flags u8, type u8
		d := m.Data
		if m.Header.Type != syscall.RTM_NEWNEIGH || len(d) < 12 || d[0] != syscall.AF_INET {
			continue
		}
		n := neighbor{
			ifindex: int(int32(binary.NativeEndian.Uint32(d[4:8]))),
			state:   binary.NativeEndian.Uint16(d[8:10]),
		}
		attrs := d[12:]
		for len(attrs) >= 4 {
			l := int(binary.NativeEndian.Uint16(attrs[0:2]))
			if l < 4 || l > len(attrs) {
				break
			}
			v := attrs[4:l]
			switch binary.NativeEndian.Uint16(attrs[2:4]) & 0x3fff {
			case 1: // NDA_DST
				if len(v) == 4 {
					n.ip = netip.AddrFrom4([4]byte(v))
				}
			case 2: // NDA_LLADDR
				n.mac = append(net.HardwareAddr(nil), v...)
			}
			next := (l + 3) &^ 3
			if next >= len(attrs) {
				break
			}
			attrs = attrs[next:]
		}
		if n.ip.IsValid() {
			out = append(out, n)
		}
	}
	return out, nil
}

func isZeroMAC(mac net.HardwareAddr) bool {
	for _, b := range mac {
		if b != 0 {
			return false
		}
	}
	return true
}
