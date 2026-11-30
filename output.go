package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// clean makes a network-supplied string safe to print: control and
// formatting characters (terminal escapes, bidi overrides) become spaces,
// whitespace is collapsed and the result is cut to maxRunes (0 = no limit).
func clean(s string, maxRunes int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		r := []rune(s)
		s = strings.TrimSpace(string(r[:maxRunes-1])) + "…"
	}
	return s
}

func sameName(a, b string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSuffix(s, "."))
		s = strings.TrimSuffix(s, ".local")
		return strings.NewReplacer(" ", "", "-", "", "_", "", "'", "", "’", "").Replace(s)
	}
	return norm(a) == norm(b)
}

// details is the free-form description column.
func (h *Host) details() string {
	var parts []string
	if h.Self {
		parts = append(parts, "this device")
	}
	if h.Gateway {
		parts = append(parts, "gateway")
	}
	friendly := clean(h.Friendly, 0)
	if friendly != "" && !sameName(friendly, h.Hostname()) {
		parts = append(parts, friendly)
	}
	if model := clean(h.Model, 0); model != "" && !strings.EqualFold(model, friendly) {
		parts = append(parts, model)
	}
	return strings.Join(parts, ", ")
}

func (h *Host) methodList() []string {
	m := make([]string, 0, len(h.Methods))
	for k := range h.Methods {
		m = append(m, k)
	}
	slices.Sort(m)
	return m
}

func joinPorts(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

func macString(h *Host) string {
	if h.MAC == nil {
		return ""
	}
	return h.MAC.String()
}

func writeTable(w io.Writer, targets []*Target, hosts []*Host, opts *options, elapsed time.Duration, color bool) {
	ifaces := map[string]bool{}
	for _, t := range targets {
		if t.OnLink() {
			ifaces[t.Iface.Name] = true
		}
	}
	width := map[string]int{"vendor": 24, "host": 32, "details": 44}
	if opts.verbose {
		width = map[string]int{"vendor": 40, "host": 48, "details": 72}
	}

	header := []string{"IP ADDRESS", "MAC ADDRESS", "VENDOR", "HOSTNAME", "DETAILS"}
	if len(ifaces) > 1 {
		header = append(header, "INTERFACE")
	}
	if len(opts.ports) > 0 {
		header = append(header, "OPEN PORTS")
	}
	if opts.verbose {
		header = append(header, "SEEN VIA", "MDNS SERVICES")
	}
	rows := [][]string{header}
	for _, h := range hosts {
		row := []string{
			h.IP.String(),
			macString(h),
			clean(h.Vendor, width["vendor"]),
			clean(h.Hostname(), width["host"]),
			clean(h.details(), width["details"]),
		}
		if len(ifaces) > 1 {
			row = append(row, h.Iface)
		}
		if len(opts.ports) > 0 {
			row = append(row, joinPorts(h.Ports))
		}
		if opts.verbose {
			row = append(row, strings.Join(h.methodList(), ","), clean(strings.Join(h.Services, ","), 0))
		}
		rows = append(rows, row)
	}

	widths := make([]int, len(header))
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], utf8.RuneCountInString(c))
		}
	}
	for i, r := range rows {
		var b strings.Builder
		for j, c := range r {
			if j == len(r)-1 {
				b.WriteString(c)
			} else {
				b.WriteString(c + strings.Repeat(" ", widths[j]-utf8.RuneCountInString(c)+2))
			}
		}
		line := strings.TrimRight(b.String(), " ")
		if i == 0 && color {
			line = "\033[1m" + line + "\033[0m"
		}
		fmt.Fprintln(w, line)
	}

	var nets []string
	for _, t := range targets {
		nets = append(nets, t.String())
	}
	noun := "devices"
	if len(hosts) == 1 {
		noun = "device"
	}
	summary := fmt.Sprintf("%d %s found on %s in %.1fs", len(hosts), noun, strings.Join(nets, ", "), elapsed.Seconds())
	if color {
		summary = "\033[2m" + summary + "\033[0m"
	}
	fmt.Fprintf(w, "\n%s\n", summary)
}

type jsonNetwork struct {
	Network   string `json:"network"`
	Interface string `json:"interface,omitempty"`
	LocalIP   string `json:"local_ip,omitempty"`
	Gateway   string `json:"gateway,omitempty"`
}

type jsonDevice struct {
	IP           string            `json:"ip"`
	MAC          string            `json:"mac,omitempty"`
	Vendor       string            `json:"vendor,omitempty"`
	Hostname     string            `json:"hostname,omitempty"`
	Names        map[string]string `json:"names,omitempty"`
	Name         string            `json:"name,omitempty"`
	Model        string            `json:"model,omitempty"`
	Services     []string          `json:"services,omitempty"`
	OpenPorts    []int             `json:"open_ports,omitempty"`
	UPnPServer   string            `json:"upnp_server,omitempty"`
	Interface    string            `json:"interface,omitempty"`
	Gateway      bool              `json:"gateway,omitempty"`
	Self         bool              `json:"self,omitempty"`
	DiscoveredBy []string          `json:"discovered_by"`
}

type jsonResult struct {
	Networks  []jsonNetwork `json:"networks"`
	Devices   []jsonDevice  `json:"devices"`
	ElapsedMS int64         `json:"elapsed_ms"`
}

func writeJSON(w io.Writer, targets []*Target, hosts []*Host, elapsed time.Duration) error {
	res := jsonResult{Networks: []jsonNetwork{}, Devices: []jsonDevice{}, ElapsedMS: elapsed.Milliseconds()}
	for _, t := range targets {
		n := jsonNetwork{Network: t.Prefix.String()}
		if t.OnLink() {
			n.Interface, n.LocalIP = t.Iface.Name, t.LocalIP.String()
		}
		if t.Gateway.IsValid() {
			n.Gateway = t.Gateway.String()
		}
		res.Networks = append(res.Networks, n)
	}
	for _, h := range hosts {
		names := map[string]string{}
		for k, v := range h.Names {
			names[k] = clean(v, 0)
		}
		services := make([]string, len(h.Services))
		for i, s := range h.Services {
			services[i] = clean(s, 0)
		}
		res.Devices = append(res.Devices, jsonDevice{
			IP:           h.IP.String(),
			MAC:          macString(h),
			Vendor:       h.Vendor,
			Hostname:     clean(h.Hostname(), 0),
			Names:        names,
			Name:         clean(h.Friendly, 0),
			Model:        clean(h.Model, 0),
			Services:     services,
			OpenPorts:    h.Ports,
			UPnPServer:   clean(h.Server, 0),
			Interface:    h.Iface,
			Gateway:      h.Gateway,
			Self:         h.Self,
			DiscoveredBy: h.methodList(),
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// status shows a transient progress line on stderr when it is a terminal.
type status struct{ on bool }

func newStatus(enabled bool) *status { return &status{on: enabled && isTerminal(os.Stderr)} }

func (s *status) show(msg string) {
	if s.on {
		fmt.Fprintf(os.Stderr, "\r\033[K%s", msg)
	}
}

func (s *status) clear() {
	if s.on {
		fmt.Fprint(os.Stderr, "\r\033[K")
	}
}
