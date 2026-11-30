// Command lanscan discovers the devices on the local network.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// version is set at build time by the Makefile. Builds made with
// `go install module@version` fall back to the module version.
var version = "dev"

func versionString() string {
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(bi.Main.Version, "v") {
			return strings.TrimPrefix(bi.Main.Version, "v")
		}
	}
	return version
}

const usageText = `lanscan - discover devices on your local network

Usage:
  lanscan [options] [network ...]

With no arguments, lanscan scans the IPv4 subnet of every active LAN
interface. Name networks (CIDR, e.g. 192.168.1.0/24) or single addresses
to scan just those.

Options:
  -i, --interface NAME   scan only the network on interface NAME
  -t, --timeout DUR      how long to wait for replies, e.g. 500ms, 2s (default 1s)
  -p, --ports            also check common TCP ports on each device found
      --port-list LIST   ports to check, e.g. 22,80,443,8000-8100 (implies -p)
  -n, --no-resolve       skip name lookups (mDNS, DNS, NetBIOS, UPnP)
  -j, --json             print results as JSON
  -q, --quiet            print only the IP addresses found, one per line
  -v, --verbose          also show how each device was found and its mDNS services
      --max-hosts N      largest network to scan as a whole (default 4096)
  -V, --version          print the version and exit
  -h, --help             show this help and exit

How it works:
  Devices are found by ARP (every IPv4 device on the segment must answer it),
  plus mDNS/Bonjour and SSDP/UPnP announcements. Names and models come from
  mDNS, reverse DNS, NetBIOS and UPnP descriptions; vendors from the MAC
  address. ARP scanning needs root or the CAP_NET_RAW capability; without it
  lanscan falls back to the kernel's ARP cache.

Examples:
  lanscan                       scan every local network
  lanscan -p                    ...and check which common ports are open
  lanscan -i eth0 --json        scan eth0's network, output JSON
  lanscan 10.0.0.0/24 10.0.1.7  scan specific networks or addresses
`

type options struct {
	iface    string
	timeout  time.Duration
	ports    []int
	resolve  bool
	json     bool
	quiet    bool
	verbose  bool
	maxHosts int
	targets  []string
}

var errVersion = errors.New("version requested")

// durationValue accepts Go durations ("500ms", "2s") or plain seconds ("1.5").
type durationValue struct{ d *time.Duration }

func (v durationValue) String() string {
	if v.d == nil {
		return ""
	}
	return v.d.String()
}

func (v durationValue) Set(s string) error {
	d, err := time.ParseDuration(s)
	if err != nil {
		f, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil {
			return errors.New("expected a duration such as 500ms or 2s")
		}
		d = time.Duration(f * float64(time.Second))
	}
	if d <= 0 || d > time.Minute {
		return errors.New("must be between 1ms and 1m")
	}
	*v.d = d
	return nil
}

func parseArgs(args []string) (*options, error) {
	o := &options{timeout: time.Second, maxHosts: 4096}
	var ports, noResolve, showVersion bool
	var portList string

	fs := flag.NewFlagSet("lanscan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for _, n := range []string{"i", "interface"} {
		fs.StringVar(&o.iface, n, "", "")
	}
	for _, n := range []string{"t", "timeout"} {
		fs.Var(durationValue{&o.timeout}, n, "")
	}
	for _, n := range []string{"p", "ports"} {
		fs.BoolVar(&ports, n, false, "")
	}
	fs.StringVar(&portList, "port-list", "", "")
	for _, n := range []string{"n", "no-resolve"} {
		fs.BoolVar(&noResolve, n, false, "")
	}
	for _, n := range []string{"j", "json"} {
		fs.BoolVar(&o.json, n, false, "")
	}
	for _, n := range []string{"q", "quiet"} {
		fs.BoolVar(&o.quiet, n, false, "")
	}
	for _, n := range []string{"v", "verbose"} {
		fs.BoolVar(&o.verbose, n, false, "")
	}
	fs.IntVar(&o.maxHosts, "max-hosts", 4096, "")
	for _, n := range []string{"V", "version"} {
		fs.BoolVar(&showVersion, n, false, "")
	}

	// Allow options after positional arguments: lanscan 10.0.0.0/24 -j
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		o.targets = append(o.targets, fs.Arg(0))
		args = fs.Args()[1:]
	}

	if showVersion {
		return nil, errVersion
	}
	if o.json && o.quiet {
		return nil, errors.New("--json and --quiet cannot be combined")
	}
	if o.maxHosts < 1 {
		return nil, errors.New("--max-hosts must be at least 1")
	}
	switch {
	case portList != "":
		p, err := parsePorts(portList)
		if err != nil {
			return nil, fmt.Errorf("--port-list: %w", err)
		}
		o.ports = p
	case ports:
		o.ports = commonPorts
	}
	o.resolve = !noResolve
	return o, nil
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Print(usageText)
		return
	case errors.Is(err, errVersion):
		fmt.Println("lanscan", versionString())
		return
	case err != nil:
		fmt.Fprintf(os.Stderr, "lanscan: %v\nTry 'lanscan --help' for more information.\n", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, opts)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, opts *options) int {
	targets, warnings, err := resolveTargets(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lanscan:", err)
		return 1
	}
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "lanscan:", w)
	}

	var nets []string
	for _, t := range targets {
		nets = append(nets, t.String())
	}
	st := newStatus(!opts.quiet && !opts.json)
	st.show("Scanning " + strings.Join(nets, ", ") + " ...")

	start := time.Now()
	s := newScanner(opts, targets)
	s.run(ctx)
	elapsed := time.Since(start)
	st.clear()

	if !opts.quiet {
		for _, n := range s.notes {
			fmt.Fprintln(os.Stderr, "lanscan: note:", n)
		}
	}
	hosts := s.reg.Hosts()
	switch {
	case opts.json:
		if err := writeJSON(os.Stdout, targets, hosts, elapsed); err != nil {
			fmt.Fprintln(os.Stderr, "lanscan:", err)
			return 1
		}
	case opts.quiet:
		for _, h := range hosts {
			fmt.Println(h.IP)
		}
	default:
		color := isTerminal(os.Stdout) && os.Getenv("NO_COLOR") == ""
		writeTable(os.Stdout, targets, hosts, opts, elapsed, color)
	}
	if ctx.Err() != nil {
		fmt.Fprintln(os.Stderr, "lanscan: interrupted; results are incomplete")
		return 130
	}
	return 0
}
