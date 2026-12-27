// Synthetic AA55 UDP fixture, no real hardware contacted.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log"
	"math"
	"net"
)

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

func main() {
	conn, e := net.ListenPacket("udp4", "0.0.0.0:8899")
	if e != nil {
		log.Fatal(e)
	}
	defer conn.Close()
	buf := make([]byte, 512)
	for {
		n, peer, e := conn.ReadFrom(buf)
		if e != nil {
			log.Fatal(e)
		}
		var response []byte
		if bytes.Equal(buf[:n], esIDRequest()) {
			p := make([]byte, 77)
			copy(p[31:47], "FIXTUREES0000001")
			response = append([]byte{0xaa, 0x55, 0x7f, 0xc0, 1, 0x82, byte(len(p))}, p...)
			response = binary.BigEndian.AppendUint16(response, sum16(response))
		} else if n == 8 && buf[1] == 3 && crc16(buf[:6]) == binary.LittleEndian.Uint16(buf[6:8]) {
			q := query{buf[0], binary.BigEndian.Uint16(buf[2:4]), binary.BigEndian.Uint16(buf[4:6])}
			if !allowedQuery(q) {
				continue
			}
			response = frame(q, synthetic(q, false, false))
		} else {
			continue
		}
		_, _ = conn.WriteTo(response, peer)
	}
}
