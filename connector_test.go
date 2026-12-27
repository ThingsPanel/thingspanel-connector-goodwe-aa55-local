package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	sdk "github.com/thingspanel/device-connector-sdk-go"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func allowLoop(t *testing.T) []*net.IPNet {
	t.Helper()
	a, e := parseCIDRs("127.0.0.1/32", true)
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func frame(q query, payload []byte) []byte {
	b := append([]byte{0xaa, 0x55, q.addr, 3, byte(len(payload))}, payload...)
	return binary.LittleEndian.AppendUint16(b, crc16(b[2:]))
}
func synthetic(q query, changed, allSentinel bool) []byte {
	p := make([]byte, q.count*2)
	put := func(n int, v uint32) { binary.BigEndian.PutUint32(p[n:], v) }
	switch q {
	case dtID, etID:
		serial := "FIXTUREDT0000001"
		if q == etID {
			serial = "FIXTUREET0000001"
		}
		if changed {
			serial = "CHANGED000000001"
		}
		copy(p[6:22], serial)
	case dtPower:
		put(0, 12470)
	case dtEnergy:
		put(0, 299844)
	case esPV:
		put(0, 1500)
	case esGrid:
		put(0, ^uint32(319))
	case esBattery:
		put(0, ^uint32(199))
	case esSOC:
		binary.BigEndian.PutUint16(p, 68)
	case etRunning:
		for i, r := range []int{35105, 35109, 35113, 35117} {
			v := []uint32{400, 431, 0xffffffff, 0xffffffff}[i]
			if allSentinel {
				v = 0xffffffff
			}
			put((r-35100)*2, v)
		}
		// Reserved register 35139 intentionally nonzero to catch incorrect signed 32-bit extraction.
		binary.BigEndian.PutUint16(p[(35139-35100)*2:], 0x2376)
		binary.BigEndian.PutUint16(p[(35140-35100)*2:], 5403)
		put((35182-35100)*2, ^uint32(2511))
		put((35191-35100)*2, 60853)
		put((35209-35100)*2, 1234)
	case etGridEnergy:
		put(0, math.Float32bits(123500))
	case etBatteryInfo:
		binary.BigEndian.PutUint16(p[14:], 95)
	}
	return p
}

type udpFixture struct {
	conn                                net.PacketConn
	corrupt, fail, changed, allSentinel atomic.Bool
	unexpected                          atomic.Int64
	mu                                  sync.Mutex
	times                               []time.Time
}

func serveFixture(t *testing.T) *udpFixture {
	t.Helper()
	conn, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	f := &udpFixture{conn: conn}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, addr, e := conn.ReadFrom(buf)
			if e != nil {
				return
			}
			f.mu.Lock()
			f.times = append(f.times, time.Now())
			f.mu.Unlock()
			if f.fail.Load() {
				continue
			}
			var response []byte
			if bytes.Equal(buf[:n], esIDRequest()) {
				p := make([]byte, 77)
				serial := "FIXTUREES0000001"
				if f.changed.Load() {
					serial = "CHANGED000000001"
				}
				copy(p[31:47], serial)
				response = append([]byte{0xaa, 0x55, 0x7f, 0xc0, 1, 0x82, byte(len(p))}, p...)
				response = binary.BigEndian.AppendUint16(response, sum16(response))
			} else if n == 8 && buf[1] == 3 && crc16(buf[:6]) == binary.LittleEndian.Uint16(buf[6:8]) {
				q := query{buf[0], binary.BigEndian.Uint16(buf[2:4]), binary.BigEndian.Uint16(buf[4:6])}
				if !allowedQuery(q) {
					f.unexpected.Add(1)
					continue
				}
				response = frame(q, synthetic(q, f.changed.Load(), f.allSentinel.Load()))
			} else {
				f.unexpected.Add(1)
				continue
			}
			if f.corrupt.Load() {
				response[len(response)-1] ^= 1
			}
			_, _ = conn.WriteTo(response, addr)
		}
	}()
	t.Cleanup(func() { conn.Close(); <-done })
	return f
}
func cfg(t *testing.T, f *udpFixture, profile string) map[string]any {
	t.Helper()
	host, port, e := net.SplitHostPort(f.conn.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	return map[string]any{"host": host, "port": port, "profile": profile, "timeout_seconds": 1, "interval_seconds": 2}
}
func config(t *testing.T, v map[string]any) endpointConfig {
	t.Helper()
	c, e := parseConfig(v)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func samp(t *testing.T, c endpointConfig) sample {
	t.Helper()
	s, e := collect(context.Background(), c, allowLoop(t))
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func TestWireChecksumAndForeignFrames(t *testing.T) {
	// Published evcc capture request vectors, not copied proprietary data.
	known, _ := hex.DecodeString("7f0375940049")
	if crc16(known) != 0xc2d5 {
		t.Fatal("CRC variant wrong")
	}
	req, e := readRequest(etRunning)
	if e != nil || hex.EncodeToString(req) != "f703891c007d7ae7" {
		t.Fatal("known ET block query mismatch")
	}
	if hex.EncodeToString(esIDRequest()) != "aa55c07f0102000241" {
		t.Fatalf("ES info request mismatch %x", esIDRequest())
	}
	if _, e := readRequest(query{0x7f, 1, 2}); e == nil {
		t.Fatal("arbitrary register read accepted")
	}
	good := frame(dtPower, []byte{0, 0, 0x30, 0xb6})
	if p, e := readResponse(good, dtPower); e != nil || i32(p) != 12470 {
		t.Fatal("valid RTU response rejected")
	}
	mutations := [][]byte{good[:3], append(bytes.Clone(good), 0), frame(esSOC, []byte{0, 2}), frame(query{0xf7, 30127, 2}, []byte{0, 0, 0x30, 0xb6})}
	for _, offset := range []int{0, 1, 2, 3, 4, 5, len(good) - 1} {
		b := bytes.Clone(good)
		b[offset] ^= 1
		mutations = append(mutations, b)
	}
	for _, b := range mutations {
		if _, e := readResponse(b, dtPower); e == nil {
			t.Fatal("invalid datagram accepted")
		}
	}
	f := serveFixture(t)
	f.corrupt.Store(true)
	for _, profile := range []string{"dt", "es", "et"} {
		if _, e := collect(context.Background(), config(t, cfg(t, f, profile)), allowLoop(t)); e == nil {
			t.Fatal("bad response checksum accepted", profile)
		}
	}
}
func TestThreeProfilesAndIdentity(t *testing.T) {
	f := serveFixture(t)
	expected := []struct {
		profile string
		fields  map[string]float64
	}{
		{"dt", map[string]float64{"pv_power_w": 12470, "pv_energy_kwh": 29984.4}},
		{"es", map[string]float64{"pv_power_w": 1500, "grid_power_w": -320, "battery_power_w": -200, "battery_soc_pct": 68}},
		{"et", map[string]float64{"pv_power_w": 831, "pv_valid_channels": 2, "pv_energy_kwh": 6085.3, "grid_power_w": -5403, "grid_import_energy_kwh": 123.5, "battery_power_w": -2512, "battery_discharge_energy_kwh": 123.4, "battery_soc_pct": 95}},
	}
	ids := map[string]bool{}
	for _, expected := range expected {
		c := config(t, cfg(t, f, expected.profile))
		s := samp(t, c)
		if !strings.HasPrefix(s.remoteID, "goodwe-") || ids[s.remoteID] || len(s.values) != len(expected.fields) {
			t.Fatal("identity collision or field count")
		}
		ids[s.remoteID] = true
		for k, v := range expected.fields {
			n, ok := s.values[k].(float64)
			if !ok || math.Abs(n-v) > 1e-7 {
				t.Fatalf("%s %s expected %v got %v", expected.profile, k, v, n)
			}
		}
		if samp(t, c).remoteID != s.remoteID {
			t.Fatal("identity unstable")
		}
	}
	f.changed.Store(true)
	if ids[samp(t, config(t, cfg(t, f, "et"))).remoteID] {
		t.Fatal("replaced physical serial not detected")
	}
	if f.unexpected.Load() != 0 {
		t.Fatal("non-whitelist query")
	}
}
func TestSentinelsAndUsage(t *testing.T) {
	f := serveFixture(t)
	v := cfg(t, f, "et")
	v["usage"] = "pv"
	c := config(t, v)
	s := samp(t, c)
	if len(s.values) != 3 || s.values["pv_valid_channels"] != 2.0 {
		t.Fatal("unsupported channels misrepresented")
	}
	f.allSentinel.Store(true)
	if _, e := collect(context.Background(), c, allowLoop(t)); e == nil {
		t.Fatal("all missing MPPT accepted")
	}
	m := cfg(t, f, "dt")
	m["usage"] = "battery"
	if _, e := parseConfig(m); e == nil {
		t.Fatal("unsupported DT usage")
	}
	if e := addSOC(map[string]any{}, 65535); e == nil {
		t.Fatal("sentinel SOC accepted")
	}
	if e := addSOC(map[string]any{}, 101); e == nil {
		t.Fatal("invalid SOC accepted")
	}
}
func TestEndpointLimits(t *testing.T) {
	f := serveFixture(t)
	c := config(t, cfg(t, f, "dt"))
	deny, _ := parseCIDRs("192.0.2.10/32", true)
	if _, e := collect(context.Background(), c, deny); e == nil {
		t.Fatal("allowlist bypass")
	}
	for _, a := range []string{"", "0.0.0.0/0", "::/0", "bad"} {
		if _, e := parseCIDRs(a, true); e == nil {
			t.Fatal("invalid CIDR accepted")
		}
	}
	for _, host := range []string{"http://x", "x:y", "x/y", "x@y", "x\n", "fe80::1"} {
		v := cfg(t, f, "dt")
		v["host"] = host
		if _, e := parseConfig(v); e == nil {
			t.Fatal("invalid host accepted")
		}
	}
	if _, e := parseConfig(map[string]any{"host": "192.0.2.5", "profile": "dt", "port": 9999}); e == nil {
		t.Fatal("custom nonloopback port accepted")
	}
	// Concurrent same-peer samples must not overlap read requests.
	a := config(t, cfg(t, f, "es"))
	b := config(t, cfg(t, f, "dt"))
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, v := range []endpointConfig{a, b} {
		wg.Add(1)
		go func(c endpointConfig) {
			defer wg.Done()
			_, e := collect(context.Background(), c, allowLoop(t))
			errs <- e
		}(v)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := 1; i < len(f.times); i++ {
		if f.times[i].Sub(f.times[i-1]) < 90*time.Millisecond {
			t.Fatal("peer send pacing violated")
		}
	}
}
func TestSDKDiscoveryAndForm(t *testing.T) {
	f := serveFixture(t)
	h := newHandler(sdk.ConnectorInfo{}, allowLoop(t))
	server := httptest.NewServer(sdk.NewServer(sdk.ConnectorInfo{ServiceIdentifier: "goodwe-aa55-local", InstanceID: "test"}, h))
	defer server.Close()
	get := func(path string) string {
		r, e := http.Get(server.URL + path)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		b, e := io.ReadAll(r.Body)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	if !strings.Contains(get("/health"), "ok") || !strings.Contains(get("/api/v1/form/config"), "profile") || !strings.Contains(get("/api/v1/form/config?form_type=CFG"), "device_number") {
		t.Fatal("SDK health/form")
	}
	for _, profile := range []string{"dt", "es", "et"} {
		v := marshal(cfg(t, f, profile))
		d, e := h.ListDevices(context.Background(), sdk.DeviceListRequest{Voucher: v, Page: 1})
		if e != nil || len(d.List) != 1 {
			t.Fatalf("discovery %v", e)
		}
		dev := d.List[0]
		var p map[string]string
		if json.Unmarshal([]byte(dev.ProtocolConfig), &p) != nil || p["device_number"] != dev.DeviceNumber || p["remote_id"] != dev.DeviceNumber || len(p) != 2 {
			t.Fatal("external ID missing")
		}
		path := "/api/v1/plugin/device/list?voucher=" + url.QueryEscape(v)
		body := get(path + "&page=1")
		if !strings.Contains(body, dev.DeviceNumber) || strings.Contains(body, "FIXTURE") {
			t.Fatal("identity leak or missing ID")
		}
		if strings.Contains(get(path+"&page=2"), "device_name") {
			t.Fatal("pagination")
		}
	}
	r, e := http.Post(server.URL+"/api/v1/device/command", "application/json", strings.NewReader(`{"device_id":"test","command":{"power":1000}}`))
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	if r.StatusCode < 300 {
		t.Fatal("write accepted")
	}
}

type lifecycleEvent struct {
	id, token string
	s         *sample
}

func waitEvent(t *testing.T, events <-chan lifecycleEvent, match func(lifecycleEvent) bool) {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		select {
		case e := <-events:
			if match(e) {
				return
			}
		case <-timer.C:
			t.Fatal("missing event")
			return
		}
	}
}
func TestMockPlatformLifecycle(t *testing.T) {
	f := serveFixture(t)
	v := cfg(t, f, "dt")
	s := samp(t, config(t, v))
	var mu sync.Mutex
	present := true
	token := "device-A"
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer runtime-only" || r.URL.Path != "/api/v1/plugin/service/access/list" {
			w.WriteHeader(403)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		ds := []map[string]any{}
		if present {
			ds = append(ds, map[string]any{"id": "bound", "device_number": "svc-namespaced", "protocol_config": map[string]any{"remote_id": s.remoteID, "device_number": s.remoteID, "host": "169.254.169.254", "profile": "et"}, "voucher": map[string]any{"username": token}})
		}
		json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"voucher": v, "devices": ds}}})
	}))
	defer platform.Close()
	info := sdk.ConnectorInfo{ServiceIdentifier: "goodwe-aa55-local", RuntimeToken: "runtime-only", BackendURL: platform.URL}
	h := newHandler(info, allowLoop(t))
	defer h.clearBindings()
	events := make(chan lifecycleEvent, 64)
	h.sink = func(id, token string, s *sample) error { events <- lifecycleEvent{id, token, s}; return nil }
	client := sdk.NewPlatformClient(info, nil)
	reconcile := func() {
		if e := reconcileOnce(context.Background(), client, h); e != nil {
			t.Fatal(e)
		}
	}
	reconcile()
	bound, _ := h.snapshot()
	if value(bound["bound"], "device_number") != s.remoteID || value(bound["bound"], "platform_device_number") != "svc-namespaced" || value(bound["bound"], "profile") != "dt" {
		t.Fatal("identity/profile overwritten")
	}
	online := func(token string) func(lifecycleEvent) bool {
		return func(e lifecycleEvent) bool { return e.id == "bound" && e.token == token && e.s != nil }
	}
	waitEvent(t, events, online("device-A"))
	f.corrupt.Store(true)
	waitEvent(t, events, func(e lifecycleEvent) bool { return e.id == "bound" && e.s == nil })
	f.corrupt.Store(false)
	waitEvent(t, events, online("device-A"))
	f.changed.Store(true)
	waitEvent(t, events, func(e lifecycleEvent) bool { return e.id == "bound" && e.s == nil })
	f.changed.Store(false)
	mu.Lock()
	token = "device-B"
	mu.Unlock()
	reconcile()
	waitEvent(t, events, online("device-B"))
	mu.Lock()
	present = false
	mu.Unlock()
	reconcile()
	if b, _ := h.snapshot(); len(b) != 0 {
		t.Fatal("binding left after unbind")
	}
	for len(events) > 0 {
		<-events
	}
	select {
	case <-events:
		t.Fatal("publish after unbind")
	case <-time.After(250 * time.Millisecond):
	}
	if f.unexpected.Load() != 0 {
		t.Fatal("write or foreign query")
	}
}
