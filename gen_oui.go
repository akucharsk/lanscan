//go:build ignore

// gen_oui builds oui.txt.gz, the MAC-prefix-to-vendor table embedded in
// lanscan, from the IEEE Registration Authority's public listings.
//
//	go run gen_oui.go                 # download the current listings
//	go run gen_oui.go oui.csv mam.csv # or use local copies
package main

import (
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
)

var sources = []string{
	"https://standards-oui.ieee.org/oui/oui.csv",     // MA-L, 24-bit prefixes
	"https://standards-oui.ieee.org/oui28/mam.csv",   // MA-M, 28-bit
	"https://standards-oui.ieee.org/oui36/oui36.csv", // MA-S, 36-bit
}

func main() {
	log.SetFlags(0)
	src := sources
	if len(os.Args) > 1 {
		src = os.Args[1:]
	}
	entries := map[string]string{}
	for _, s := range src {
		n, err := load(s, entries)
		if err != nil {
			log.Fatalf("%s: %v", s, err)
		}
		log.Printf("%s: %d entries", s, n)
	}
	if len(entries) < 10000 {
		log.Fatalf("only %d entries; refusing to write a truncated table", len(entries))
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	f, err := os.Create("oui.txt.gz")
	if err != nil {
		log.Fatal(err)
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	for _, k := range keys {
		fmt.Fprintf(zw, "%s\t%s\n", k, entries[k])
	}
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote oui.txt.gz with %d prefixes", len(keys))
}

func load(src string, entries map[string]string) (int, error) {
	var r io.ReadCloser
	if strings.HasPrefix(src, "https://") {
		req, err := http.NewRequest(http.MethodGet, src, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; lanscan-gen-oui)")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return 0, fmt.Errorf("HTTP %s", resp.Status)
		}
		r = resp.Body
	} else {
		f, err := os.Open(src)
		if err != nil {
			return 0, err
		}
		r = f
	}
	defer r.Close()

	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	n := 0
	for i := 0; ; i++ {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return n, err
		}
		if i == 0 || len(rec) < 3 { // header: Registry,Assignment,Organization Name,...
			continue
		}
		prefix := strings.ToUpper(strings.TrimSpace(rec[1]))
		if l := len(prefix); (l != 6 && l != 7 && l != 9) || strings.Trim(prefix, "0123456789ABCDEF") != "" {
			continue
		}
		if name := cleanVendor(rec[2]); name != "" {
			entries[prefix] = name
			n++
		}
	}
	return n, nil
}

// Trailing legal-form and filler words, stripped repeatedly so that
// "TP-LINK TECHNOLOGIES CO.,LTD." becomes "TP-LINK".
var suffixRE = regexp.MustCompile(`(?i)[\s,.]+(inc|incorporated|corp|corporation|corporate|co|company|ltd|limited|llc|l\.l\.c|gmbh|ag|s\.a|sa|sas|s\.p\.a|spa|b\.v|bv|n\.v|nv|pty|pte|plc|oy|ab|a/s|kg|technologies|technology|tech|electronics|international|holdings|group|industries|industrial)\.?$`)

func cleanVendor(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	for {
		t := strings.TrimRight(s, " ,.")
		u := suffixRE.ReplaceAllString(t, "")
		if u == t || strings.TrimRight(u, " ,.") == "" {
			return t
		}
		s = u
	}
}
