package main

import (
	"encoding/binary"
	"errors"
	"strings"
)

// A minimal DNS message encoder/decoder, enough for mDNS service discovery.

const (
	dnsTypeA   = 1
	dnsTypePTR = 12
	dnsTypeTXT = 16
	dnsTypeSRV = 33
)

var errDNSFormat = errors.New("malformed DNS message")

type dnsQuestion struct {
	name  []string // labels; kept separate because mDNS instance names may contain dots
	qtype uint16
}

type dnsRecord struct {
	name  []string
	rtype uint16
	data  []byte
	off   int // offset of data in the message, for decompressing names inside it
}

type dnsMessage struct {
	raw      []byte
	id       uint16
	response bool
	records  []dnsRecord // answer, authority and additional sections together
}

func splitName(s string) []string { return strings.Split(strings.Trim(s, "."), ".") }

func nameKey(labels []string) string { return strings.ToLower(strings.Join(labels, ".")) }

func buildDNSQuery(id uint16, qs ...dnsQuestion) []byte {
	b := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[4:], uint16(len(qs)))
	for _, q := range qs {
		for _, label := range q.name {
			if label == "" || len(label) > 63 {
				continue
			}
			b = append(b, byte(len(label)))
			b = append(b, label...)
		}
		b = append(b, 0)
		b = binary.BigEndian.AppendUint16(b, q.qtype)
		b = binary.BigEndian.AppendUint16(b, 1) // class IN
	}
	return b
}

// parseDNS decodes a message. Records after a truncation point are dropped
// rather than failing the whole message.
func parseDNS(raw []byte) (*dnsMessage, error) {
	if len(raw) < 12 {
		return nil, errDNSFormat
	}
	m := &dnsMessage{raw: raw, id: binary.BigEndian.Uint16(raw[0:]), response: raw[2]&0x80 != 0}
	qd := int(binary.BigEndian.Uint16(raw[4:]))
	total := int(binary.BigEndian.Uint16(raw[6:])) + int(binary.BigEndian.Uint16(raw[8:])) + int(binary.BigEndian.Uint16(raw[10:]))
	off := 12
	for range qd {
		_, next, err := readDNSName(raw, off)
		if err != nil || next+4 > len(raw) {
			return nil, errDNSFormat
		}
		off = next + 4
	}
	for range total {
		name, next, err := readDNSName(raw, off)
		if err != nil || next+10 > len(raw) {
			break
		}
		rtype := binary.BigEndian.Uint16(raw[next:])
		rdlen := int(binary.BigEndian.Uint16(raw[next+8:]))
		start := next + 10
		if start+rdlen > len(raw) {
			break
		}
		m.records = append(m.records, dnsRecord{name: name, rtype: rtype, data: raw[start : start+rdlen], off: start})
		off = start + rdlen
	}
	return m, nil
}

// readDNSName decodes a possibly compressed name at off and returns its
// labels and the offset just past it.
func readDNSName(raw []byte, off int) ([]string, int, error) {
	var labels []string
	end := -1
	for range 255 { // bounds pointer loops
		if off >= len(raw) {
			return nil, 0, errDNSFormat
		}
		l := int(raw[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return labels, end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(raw) {
				return nil, 0, errDNSFormat
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(raw[off:]) & 0x3FFF)
		case l&0xC0 != 0:
			return nil, 0, errDNSFormat
		default:
			if off+1+l > len(raw) {
				return nil, 0, errDNSFormat
			}
			labels = append(labels, string(raw[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return nil, 0, errDNSFormat
}

// parseTXT decodes TXT record strings of the form key=value.
func parseTXT(data []byte) map[string]string {
	kv := map[string]string{}
	for len(data) > 0 {
		l := int(data[0])
		data = data[1:]
		if l > len(data) {
			break
		}
		s := string(data[:l])
		data = data[l:]
		if s == "" {
			continue
		}
		k, v, _ := strings.Cut(s, "=")
		k = strings.ToLower(k)
		if _, dup := kv[k]; !dup {
			kv[k] = v
		}
	}
	return kv
}
