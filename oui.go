package main

//go:generate go run gen_oui.go

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/hex"
	"net"
	"strings"
	"sync"
)

// oui.txt.gz maps IEEE MAC prefixes (MA-L 24-bit, MA-M 28-bit, MA-S 36-bit,
// as 6, 7 or 9 hex digits) to vendor names. Regenerate with `go generate`.
//
//go:embed oui.txt.gz
var ouiData []byte

var (
	ouiOnce sync.Once
	ouiMap  map[string]string
)

func loadOUI() {
	ouiMap = make(map[string]string, 50000)
	zr, err := gzip.NewReader(bytes.NewReader(ouiData))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		if prefix, name, ok := strings.Cut(sc.Text(), "\t"); ok {
			ouiMap[prefix] = name
		}
	}
}

func lookupVendor(mac net.HardwareAddr) string {
	if len(mac) < 6 {
		return ""
	}
	ouiOnce.Do(loadOUI)
	h := strings.ToUpper(hex.EncodeToString(mac[:6]))
	for _, n := range []int{9, 7, 6} { // most specific assignment first
		if v, ok := ouiMap[h[:n]]; ok {
			return v
		}
	}
	if mac[0]&0x02 != 0 {
		// Locally administered: phones and laptops randomise their Wi-Fi MAC
		// per network for privacy, so there is no vendor to look up.
		return "(random MAC)"
	}
	return ""
}
