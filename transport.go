package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type endpointConfig struct {
	profile, usage, host, addr string
	port                       int
	timeout, interval          time.Duration
}

func numeric(m map[string]any, k string, def, min, max int) (int, error) {
	raw, ok := m[k]
	if !ok || raw == nil || raw == "" {
		return def, nil
	}
	var n int
	switch x := raw.(type) {
	case float64:
		n = int(x)
		if float64(n) != x {
			return 0, fmt.Errorf("%s must be integer", k)
		}
	case int:
		n = x
	case string:
		var err error
		n, err = strconv.Atoi(x)
		if err != nil {
			return 0, fmt.Errorf("%s must be integer", k)
		}
	default:
		return 0, fmt.Errorf("%s must be integer", k)
	}
	if n < min || n > max {
		return 0, fmt.Errorf("%s outside range", k)
	}
	return n, nil
}
func parseCIDRs(raw string, managed bool) ([]*net.IPNet, error) {
	if strings.TrimSpace(raw) == "" {
		if managed {
			return nil, errors.New("GOODWE_AA55_ALLOWED_CIDRS required in managed mode")
		}
		raw = "127.0.0.0/8,::1/128"
	}
	var out []*net.IPNet
	for _, item := range strings.Split(raw, ",") {
		_, n, e := net.ParseCIDR(strings.TrimSpace(item))
		if e != nil {
			return nil, errors.New("invalid GOODWE_AA55_ALLOWED_CIDRS")
		}
		ones, _ := n.Mask.Size()
		if ones == 0 {
			return nil, errors.New("allowlist /0 forbidden")
		}
		out = append(out, n)
	}
	return out, nil
}
func permitted(ip net.IP, allow []*net.IPNet) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, n := range allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

var serialPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{6,32}$`)

func parseConfig(v map[string]any) (endpointConfig, error) {
	c := endpointConfig{profile: value(v, "profile"), usage: value(v, "usage"), host: strings.ToLower(value(v, "host"))}
	rawHost, _ := v["host"].(string)
	if c.host == "" || strings.ContainsAny(rawHost, "\x00\r\n\t") || strings.ContainsAny(c.host, "/\\@?#% :[]") {
		return c, errors.New("host must be IPv4 address or hostname")
	}
	switch c.profile {
	case "dt":
		if c.usage == "" {
			c.usage = "pv"
		}
		if c.usage != "pv" {
			return c, errors.New("DT supports PV read-only")
		}
	case "es", "et":
		if c.usage == "" {
			c.usage = "all"
		}
	default:
		return c, errors.New("invalid GoodWe profile")
	}
	switch c.usage {
	case "pv", "grid", "battery", "all":
	default:
		return c, errors.New("invalid usage")
	}
	var e error
	c.port, e = numeric(v, "port", 8899, 1, 65535)
	if e != nil {
		return c, e
	}
	if c.port != 8899 {
		ip := net.ParseIP(c.host)
		if ip == nil || !ip.IsLoopback() {
			return c, errors.New("custom UDP port only for local fixture")
		}
	}
	t, e := numeric(v, "timeout_seconds", 2, 1, 10)
	if e != nil {
		return c, e
	}
	wait, e := numeric(v, "interval_seconds", 15, 2, 3600)
	if e != nil {
		return c, e
	}
	c.timeout = time.Duration(t) * time.Second
	c.interval = time.Duration(wait) * time.Second
	c.addr = net.JoinHostPort(c.host, strconv.Itoa(c.port))
	return c, nil
}

type query struct {
	addr         byte
	start, count uint16
}

var (
	dtID          = query{0x7f, 30001, 40}
	dtPower       = query{0x7f, 30127, 2}
	dtEnergy      = query{0x7f, 30145, 2}
	esPV          = query{0x7f, 29958, 2}
	esGrid        = query{0x7f, 29964, 2}
	esSOC         = query{0x7f, 29966, 1}
	esBattery     = query{0x7f, 29970, 2}
	etID          = query{0xf7, 35000, 33}
	etRunning     = query{0xf7, 35100, 125}
	etGridEnergy  = query{0xf7, 36017, 2}
	etBatteryInfo = query{0xf7, 37000, 13}
)

// Only source-backed static read queries, never arbitrary register addresses or write functions from config.
func allowedQuery(q query) bool {
	switch q {
	case dtID, dtPower, dtEnergy, esPV, esGrid, esSOC, esBattery, etID, etRunning, etGridEnergy, etBatteryInfo:
		return true
	}
	return false
}
func crc16(data []byte) uint16 {
	var c uint16 = 0xffff
	for _, b := range data {
		c ^= uint16(b)
		for i := 0; i < 8; i++ {
			if c&1 != 0 {
				c = c>>1 ^ 0xa001
			} else {
				c >>= 1
			}
		}
	}
	return c
}
func readRequest(q query) ([]byte, error) {
	if !allowedQuery(q) {
		return nil, errors.New("read outside approved register plan")
	}
	b := make([]byte, 8)
	b[0], b[1] = q.addr, 3
	binary.BigEndian.PutUint16(b[2:4], q.start)
	binary.BigEndian.PutUint16(b[4:6], q.count)
	binary.LittleEndian.PutUint16(b[6:], crc16(b[:6]))
	return b, nil
}
func readResponse(buf []byte, q query) ([]byte, error) {
	if !allowedQuery(q) {
		return nil, errors.New("read outside approved register plan")
	}
	want := int(q.count) * 2
	if len(buf) != want+7 || buf[0] != 0xaa || buf[1] != 0x55 || buf[2] != q.addr || buf[3] != 3 || int(buf[4]) != want {
		return nil, errors.New("unexpected response header/address/length")
	}
	// On captured DT/ET UDP frames CRC covers the Modbus RTU content, not 0xAA55 marker.
	if crc16(buf[2:len(buf)-2]) != binary.LittleEndian.Uint16(buf[len(buf)-2:]) {
		return nil, errors.New("response CRC mismatch")
	}
	return buf[5 : len(buf)-2], nil
}
func sum16(b []byte) uint16 {
	var s uint16
	for _, v := range b {
		s += uint16(v)
	}
	return s
}
func esIDRequest() []byte {
	// AA55/0102 is the read-only version information command, not an arbitrary operation.
	b := []byte{0xaa, 0x55, 0xc0, 0x7f, 0x01, 0x02, 0}
	return binary.BigEndian.AppendUint16(b, sum16(b))
}
func esIDResponse(b []byte) ([]byte, error) {
	if len(b) < 9 || b[0] != 0xaa || b[1] != 0x55 || b[2] != 0x7f || b[3] != 0xc0 || b[4] != 1 || b[5] != 0x82 || int(b[6])+9 != len(b) || b[6] < 47 {
		return nil, errors.New("unexpected ES identity response")
	}
	if binary.BigEndian.Uint16(b[len(b)-2:]) != sum16(b[:len(b)-2]) {
		return nil, errors.New("ES identity checksum mismatch")
	}
	return b[7 : len(b)-2], nil
}

type sample struct {
	remoteID string
	values   map[string]any
	observed time.Time
}
type exchangeClient struct {
	remote  string
	timeout time.Duration
	last    time.Time
}

func newClient(ctx context.Context, c endpointConfig, allow []*net.IPNet) (*exchangeClient, error) {
	ips, e := net.DefaultResolver.LookupIPAddr(ctx, c.host)
	if e != nil || len(ips) == 0 {
		return nil, errors.New("upstream DNS failed")
	}
	for _, ip := range ips {
		if ip.IP.To4() == nil || !permitted(ip.IP, allow) || ip.IP.Equal(net.IPv4bcast) {
			return nil, errors.New("upstream address not approved IPv4 unicast")
		}
	}
	// Pin one resolved approved address for the entire sample, avoiding DNS rebinding between requests.
	return &exchangeClient{remote: net.JoinHostPort(ips[0].IP.String(), strconv.Itoa(c.port)), timeout: c.timeout}, nil
}

// A GoodWe WiFi dongle may serve only one response slot. Serialize the entire
// sample for each resolved peer, across independent bindings/discovery, without
// sharing or caching payloads across tenants. Remove idle gate entries.
type endpointGate struct {
	token chan struct{}
	refs  int
	last  time.Time
}

var gates struct {
	sync.Mutex
	m map[string]*endpointGate
}

func acquirePeer(ctx context.Context, remote string) (*endpointGate, func(), error) {
	gates.Lock()
	if gates.m == nil {
		gates.m = map[string]*endpointGate{}
	}
	g := gates.m[remote]
	if g == nil {
		g = &endpointGate{token: make(chan struct{}, 1)}
		gates.m[remote] = g
	}
	g.refs++
	gates.Unlock()
	drop := func() {
		gates.Lock()
		g.refs--
		if g.refs == 0 {
			delete(gates.m, remote)
		}
		gates.Unlock()
	}
	select {
	case g.token <- struct{}{}:
		return g, func() { <-g.token; drop() }, nil
	case <-ctx.Done():
		drop()
		return nil, nil, ctx.Err()
	}
}
func (x *exchangeClient) exchange(ctx context.Context, request []byte) ([]byte, error) {
	if !x.last.IsZero() {
		delay := 100*time.Millisecond - time.Since(x.last)
		if delay > 0 {
			tm := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				tm.Stop()
				return nil, ctx.Err()
			case <-tm.C:
			}
		}
	}
	// A connected unicast socket is fresh for each request. Peer filtering plus
	// per-request ephemeral port avoids old datagrams in our socket from prior reads.
	ctx, cancel := context.WithTimeout(ctx, x.timeout)
	defer cancel()
	conn, e := (&net.Dialer{}).DialContext(ctx, "udp4", x.remote)
	if e != nil {
		return nil, errors.New("UDP target unavailable")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	x.last = time.Now()
	if n, e := conn.Write(request); e != nil || n != len(request) {
		return nil, errors.New("UDP read-request send failed")
	}
	buf := make([]byte, 512)
	n, e := conn.Read(buf)
	if e != nil {
		return nil, errors.New("UDP response unavailable")
	}
	if n == len(buf) {
		return nil, errors.New("UDP frame too large")
	}
	return buf[:n], nil
}
func (x *exchangeClient) read(ctx context.Context, q query) ([]byte, error) {
	request, e := readRequest(q)
	if e != nil {
		return nil, e
	}
	b, e := x.exchange(ctx, request)
	if e != nil {
		return nil, e
	}
	return readResponse(b, q)
}
func (x *exchangeClient) identity(ctx context.Context, profile string) (string, error) {
	var payload []byte
	var e error
	start := 6
	if profile == "dt" {
		payload, e = x.read(ctx, dtID)
	} else if profile == "et" {
		payload, e = x.read(ctx, etID)
	} else {
		raw, err := x.exchange(ctx, esIDRequest())
		if err != nil {
			return "", err
		}
		payload, e = esIDResponse(raw)
		start = 31
	}
	if e != nil {
		return "", e
	}
	if len(payload) < start+16 {
		return "", errors.New("identity payload too short")
	}
	serial := strings.Trim(string(payload[start:start+16]), "\x00 ")
	if !serialPattern.MatchString(serial) {
		return "", errors.New("invalid inverter serial")
	}
	digest := sha256.Sum256([]byte("GoodWe\x00" + serial))
	return "goodwe-" + hex.EncodeToString(digest[:16]), nil
}
func u32(b []byte) uint32                  { return binary.BigEndian.Uint32(b) }
func i32(b []byte) float64                 { return float64(int32(u32(b))) }
func want(c endpointConfig, k string) bool { return c.usage == "all" || c.usage == k }
func addSOC(m map[string]any, v uint16) error {
	if v == 0xffff {
		return errors.New("SoC unavailable")
	}
	if v > 100 {
		return errors.New("SoC outside documented percent range")
	}
	m["battery_soc_pct"] = float64(v)
	return nil
}
func collect(ctx context.Context, c endpointConfig, allow []*net.IPNet) (sample, error) {
	x, e := newClient(ctx, c, allow)
	if e != nil {
		return sample{}, e
	}
	gate, release, e := acquirePeer(ctx, x.remote)
	if e != nil {
		return sample{}, e
	}
	defer func() {
		// Delay peer release until the source-documented 100ms gap has elapsed;
		// cancellation does not bypass pacing for another tenant waiting on peer.
		if d := 100*time.Millisecond - time.Since(x.last); !x.last.IsZero() && d > 0 {
			time.Sleep(d)
		}
		gate.last = x.last
		release()
	}()
	x.last = gate.last
	ident, e := x.identity(ctx, c.profile)
	if e != nil {
		return sample{}, e
	}
	vals := map[string]any{}
	if c.profile == "dt" {
		p, e := x.read(ctx, dtPower)
		if e != nil {
			return sample{}, e
		}
		raw := i32(p)
		if raw < 0 {
			return sample{}, errors.New("invalid PV power")
		}
		ep, e := x.read(ctx, dtEnergy)
		if e != nil {
			return sample{}, e
		}
		if u32(ep) == 0xffffffff {
			return sample{}, errors.New("PV energy unavailable")
		}
		vals["pv_power_w"] = raw
		vals["pv_energy_kwh"] = float64(u32(ep)) / 10
	} else if c.profile == "es" {
		if want(c, "pv") {
			p, e := x.read(ctx, esPV)
			if e != nil {
				return sample{}, e
			}
			v := i32(p)
			if v < 0 {
				return sample{}, errors.New("invalid PV power")
			}
			vals["pv_power_w"] = v
		}
		if want(c, "grid") {
			p, e := x.read(ctx, esGrid)
			if e != nil {
				return sample{}, e
			}
			vals["grid_power_w"] = i32(p)
		}
		if want(c, "battery") {
			p, e := x.read(ctx, esBattery)
			if e != nil {
				return sample{}, e
			}
			soc, e := x.read(ctx, esSOC)
			if e != nil {
				return sample{}, e
			}
			vals["battery_power_w"] = i32(p)
			if e = addSOC(vals, binary.BigEndian.Uint16(soc)); e != nil {
				return sample{}, e
			}
		}
	} else {
		p, e := x.read(ctx, etRunning)
		if e != nil {
			return sample{}, e
		}
		at := func(r int) []byte { return p[(r-35100)*2:] }
		if want(c, "pv") {
			var total uint64
			channels := 0
			for _, r := range []int{35105, 35109, 35113, 35117} {
				v := u32(at(r))
				if v != 0xffffffff {
					total += uint64(v)
					channels++
				}
			}
			if channels == 0 {
				return sample{}, errors.New("no PV channel values available")
			}
			vals["pv_power_w"] = float64(total)
			vals["pv_valid_channels"] = float64(channels)
			v := u32(at(35191))
			if v != 0xffffffff {
				vals["pv_energy_kwh"] = float64(v) / 10
			}
		}
		if want(c, "grid") {
			// 35139 is reserved; 35140 is signed 16-bit and positive is export in source.
			vals["grid_power_w"] = -float64(int16(binary.BigEndian.Uint16(at(35140))))
			en, e := x.read(ctx, etGridEnergy)
			if e != nil {
				return sample{}, e
			}
			v := float64(math.Float32frombits(u32(en))) / 1000
			if math.IsInf(v, 0) || math.IsNaN(v) || v < 0 {
				return sample{}, errors.New("invalid grid import energy")
			}
			vals["grid_import_energy_kwh"] = v
		}
		if want(c, "battery") {
			vals["battery_power_w"] = i32(at(35182))
			v := u32(at(35209))
			if v != 0xffffffff {
				vals["battery_discharge_energy_kwh"] = float64(v) / 10
			}
			soc, e := x.read(ctx, etBatteryInfo)
			if e != nil {
				return sample{}, e
			}
			if e = addSOC(vals, binary.BigEndian.Uint16(soc[14:16])); e != nil {
				return sample{}, e
			}
		}
	}
	return sample{ident, vals, time.Now().UTC()}, nil
}
