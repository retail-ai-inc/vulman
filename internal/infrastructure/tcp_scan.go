package infrastructure

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"vulman/internal/apperror"
)

const tcpMaxTargets = 128
const tcpMaxProbes = 100000

type TCPScanSettings struct {
	Ports       string `json:"ports"`
	Concurrency int    `json:"concurrency"`
	Rate        int    `json:"rate"`
	TimeoutMS   int    `json:"timeout_ms"`
	MaxMinutes  int    `json:"max_minutes"`
}

func DefaultTCPScanSettings() TCPScanSettings {
	return TCPScanSettings{Ports: "22,80,443,3389,8080,8443", Concurrency: 8, Rate: 10, TimeoutMS: 1000, MaxMinutes: 10}
}

type TCPScanInput struct {
	Settings          TCPScanSettings `json:"settings"`
	Addresses         []string        `json:"addresses"`
	InventoryRevision uint64          `json:"inventory_revision"`
	Confirmed         bool            `json:"confirmed"`
}

type TCPScanOptions struct {
	Settings           TCPScanSettings `json:"settings"`
	Addresses          []string        `json:"addresses"`
	InventoryRevision  uint64          `json:"inventory_revision"`
	InventoryCheckedAt time.Time       `json:"inventory_checked_at"`
	Resume             bool            `json:"resume"`
}

type TCPScanRun struct {
	Status     string          `json:"status"`
	Reason     string          `json:"reason,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at"`
	Settings   TCPScanSettings `json:"settings"`
	Targets    int             `json:"targets"`
	Total      int             `json:"total"`
	Processed  int             `json:"processed"`
	Open       int             `json:"open"`
	Closed     int             `json:"closed"`
	Timeout    int             `json:"timeout"`
	Errors     int             `json:"errors"`
}

type TCPScanSummary struct {
	Revision  uint64      `json:"revision"`
	Current   TCPScanRun  `json:"current"`
	Completed *TCPScanRun `json:"completed,omitempty"`
	Stale     bool        `json:"stale"`
	CanResume bool        `json:"can_resume"`
}

type TCPScanResult struct {
	Address   string    `json:"address"`
	OpenPorts []int     `json:"open_ports"`
	Processed int       `json:"processed"`
	Total     int       `json:"total"`
	Closed    int       `json:"closed"`
	Timeout   int       `json:"timeout"`
	Errors    int       `json:"errors"`
	CheckedAt time.Time `json:"checked_at"`
}

type TCPScanView struct {
	Summary TCPScanSummary  `json:"summary"`
	Rows    []TCPScanResult `json:"rows"`
	Total   int             `json:"total"`
	Page    int             `json:"page"`
}

func tcpError(code string) error {
	switch code {
	case "consent":
		return apperror.New("infra_tcp_consent", "Confirm authorization to send TCP connection attempts before starting or resuming a scan.")
	case "settings":
		return apperror.New("infra_tcp_settings", "Enter ports or ranges from 1 to 65535, concurrency 1–32, rate 1–100 per second, timeout 250–5000 ms, and duration 1–30 minutes.")
	case "targets":
		return apperror.New("infra_tcp_targets", "Select 1–128 in-use public IPs from the current complete inventory, with at most 100,000 IP/port pairs. Prefixes cannot be scanned.")
	case "inventory":
		return apperror.New("infra_tcp_inventory", "Complete public IP discovery first. Refresh the inventory view if discovery or project settings changed.")
	case "resume":
		return apperror.New("infra_tcp_resume", "This scan cannot resume against the current inventory or project settings. Start a new scan.")
	case "busy":
		return apperror.New("infra_tcp_busy", "Stop the active TCP scan before changing this project or refreshing its inventory. Only one TCP scan can run at a time.")
	}
	return publicError("unavailable")
}

// Parse once per run. No services database, hostnames, CIDRs or shell tools are used.
func parseTCPPorts(settings *TCPScanSettings) ([]int, error) {
	if len(settings.Ports) == 0 || len(settings.Ports) > 4096 || settings.Concurrency < 1 || settings.Concurrency > 32 || settings.Rate < 1 || settings.Rate > 100 || settings.TimeoutMS < 250 || settings.TimeoutMS > 5000 || settings.MaxMinutes < 1 || settings.MaxMinutes > 30 {
		return nil, tcpError("settings")
	}
	seen := make([]bool, 65536)
	for _, item := range strings.Split(settings.Ports, ",") {
		parts := strings.Split(strings.TrimSpace(item), "-")
		if len(parts) < 1 || len(parts) > 2 {
			return nil, tcpError("settings")
		}
		parse := func(value string) (int, error) {
			value = strings.TrimSpace(value)
			for _, char := range value {
				if char < '0' || char > '9' {
					return 0, tcpError("settings")
				}
			}
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 {
				return 0, tcpError("settings")
			}
			return port, nil
		}
		first, err := parse(parts[0])
		if err != nil {
			return nil, err
		}
		last := first
		if len(parts) == 2 {
			last, err = parse(parts[1])
			if err != nil || last < first {
				return nil, tcpError("settings")
			}
		}
		for port := first; port <= last; port++ {
			seen[port] = true
		}
	}
	ports := []int{}
	canonical := []string{}
	for port := 1; port <= 65535; port++ {
		if !seen[port] {
			continue
		}
		first := port
		ports = append(ports, port)
		for port < 65535 && seen[port+1] {
			port++
			ports = append(ports, port)
		}
		value := strconv.Itoa(first)
		if port != first {
			value += "-" + strconv.Itoa(port)
		}
		canonical = append(canonical, value)
	}
	settings.Ports = strings.Join(canonical, ",")
	return ports, nil
}

type tcpProbe struct {
	Index int
	State string
}
type tcpDialFunc func(context.Context, string, string) (net.Conn, error)

var tcpExcludedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func validTCPAddress(address string) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.String() != address || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range tcpExcludedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func tcpConnect(ctx context.Context, dial tcpDialFunc, address string, port, timeout int) string {
	// Recheck numeric public targets immediately before dialing. No DNS lookup or
	// mapped/private/link-local destination may be supplied by a UI or checkpoint.
	if !validTCPAddress(address) {
		return "error"
	}
	probe, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()
	connection, err := dial(probe, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	if connection != nil {
		_ = connection.Close()
	}
	if err == nil && connection != nil {
		return "open"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "closed"
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return "timeout"
	}
	return "error"
}

func runTCPBatch(ctx context.Context, plan tcpScanPlan, ports []int, start, end int, dial tcpDialFunc, ticks <-chan time.Time) ([]tcpProbe, error) {
	results := make([]tcpProbe, end-start)
	jobs := make(chan int)
	var workers sync.WaitGroup
	for range min(plan.Settings.Concurrency, end-start) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					continue
				}
				state := tcpConnect(ctx, dial, plan.Addresses[index/len(ports)], ports[index%len(ports)], plan.Settings.TimeoutMS)
				results[index-start] = tcpProbe{Index: index, State: state}
			}
		}()
	}
dispatch:
	for index := start; index < end; index++ {
		select {
		case <-ctx.Done():
			break dispatch
		case <-ticks:
		}
		select {
		case <-ctx.Done():
			break dispatch
		case jobs <- index:
		}
	}
	close(jobs)
	workers.Wait()
	return results, ctx.Err()
}

func (e *Engine) StartTCPScan(id string, input TCPScanInput, resume bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return publicError("unavailable")
	}
	if len(e.tcpJobs) != 0 {
		return tcpError("busy")
	}
	plan, record, err := e.store.beginTCPScan(id, input, resume)
	if err != nil {
		return err
	}
	if e.tcpJobs == nil {
		e.tcpJobs = map[string]context.CancelFunc{}
	}
	ctx, cancel := context.WithTimeout(e.ctx, time.Duration(plan.Settings.MaxMinutes)*time.Minute)
	e.tcpJobs[id] = cancel
	e.wg.Add(1)
	dial := e.tcpDial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	go func() {
		defer e.wg.Done()
		defer cancel()
		defer func() { e.mu.Lock(); delete(e.tcpJobs, id); e.mu.Unlock() }()
		settings := plan.Settings
		ports, err := parseTCPPorts(&settings)
		if err != nil {
			_ = e.store.stopTCPScan(id, record, "unavailable")
			return
		}
		limiter := time.NewTicker(time.Second / time.Duration(plan.Settings.Rate))
		defer limiter.Stop()
		for record.Current.Processed < record.Current.Total {
			start := record.Current.Processed
			end := min(start+min(32, 2*settings.Concurrency), record.Current.Total)
			results, err := runTCPBatch(ctx, plan, ports, start, end, dial, limiter.C)
			if err != nil {
				reason := "interrupted"
				if errors.Is(err, context.DeadlineExceeded) {
					reason = "limit"
				}
				_ = e.store.stopTCPScan(id, record, reason)
				return
			}
			if err := e.store.commitTCPScan(id, &record, plan, ports, results); err != nil {
				_ = e.store.stopTCPScan(id, record, "unavailable")
				return
			}
		}
	}()
	return nil
}

func (e *Engine) CancelTCPScan(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if cancel := e.tcpJobs[id]; cancel != nil {
		cancel()
	}
}

func normalizeTCPAddresses(addresses []string) ([]string, error) {
	if len(addresses) < 1 || len(addresses) > tcpMaxTargets {
		return nil, tcpError("targets")
	}
	addresses = slices.Clone(addresses)
	sort.Strings(addresses)
	addresses = slices.Compact(addresses)
	return addresses, nil
}
