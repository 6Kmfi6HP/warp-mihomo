package warp

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPropTOSTimestamp(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x4c3ea18, 0xe0cb0fe))
	const trials = 300
	for i := range trials {
		sec := rng.Int64N(4_000_000_000) - 1_000_000_000
		nsec := int64(rng.IntN(1_000_000_000))
		offsetSec := rng.IntN(24*3600) - 12*3600
		loc := time.FixedZone(fmt.Sprintf("Z%d", i), offsetSec)
		ts := time.Unix(sec, nsec).In(loc)

		got := TOSTimestamp(ts)
		if strings.Contains(got, "Z") {
			t.Fatalf("trial %d: TOSTimestamp(%v) = %q contains Z", i, ts, got)
		}
		if !strings.HasSuffix(got, "+00:00") && !strings.HasSuffix(got, "-00:00") {
			t.Fatalf("trial %d: TOSTimestamp(%v) = %q missing UTC offset", i, ts, got)
		}
		parsed, err := time.Parse("2006-01-02T15:04:05.000-07:00", got)
		if err != nil {
			t.Fatalf("trial %d: parse %q: %v", i, got, err)
		}
		want := ts.UTC().Truncate(time.Millisecond)
		if !parsed.Equal(want) {
			t.Fatalf("trial %d: parsed %v != want %v (raw=%q)", i, parsed, want, got)
		}
	}
}

func TestPropPemBody(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x4c3ea18a, 0xe0cb0fea))
	const trials = 300
	headers := []string{"PUBLIC KEY", "EC PUBLIC KEY", "PRIVATE KEY", "RSA PUBLIC KEY", "CERTIFICATE"}
	ws := []string{"", " ", "\t", "\n", "\r\n", "  \n  "}

	for i := range trials {
		n := 1 + rng.IntN(96)
		raw := make([]byte, n)
		for j := range raw {
			raw[j] = byte(rng.IntN(256))
		}
		b64 := base64.StdEncoding.EncodeToString(raw)

		// Split base64 into random chunks with random whitespace and optional PEM header/footer.
		var sb strings.Builder
		hdr := headers[rng.IntN(len(headers))]
		hasPEM := rng.IntN(2) == 0
		if hasPEM {
			sb.WriteString(ws[rng.IntN(len(ws))])
			sb.WriteString("-----BEGIN ")
			sb.WriteString(hdr)
			sb.WriteString("-----")
			sb.WriteString(ws[rng.IntN(len(ws))])
		}
		pos := 0
		for pos < len(b64) {
			step := 1 + rng.IntN(16)
			end := min(pos+step, len(b64))
			sb.WriteString(b64[pos:end])
			sb.WriteString(ws[rng.IntN(len(ws))])
			pos = end
		}
		if hasPEM {
			sb.WriteString("-----END ")
			sb.WriteString(hdr)
			sb.WriteString("-----")
			sb.WriteString(ws[rng.IntN(len(ws))])
		}

		got, err := pemBody(sb.String())
		if err != nil {
			t.Fatalf("trial %d: pemBody failed on valid input: %v", i, err)
		}
		if got != b64 {
			t.Fatalf("trial %d: got %q, want %q", i, got, b64)
		}
		dec, err := base64.StdEncoding.DecodeString(got)
		if err != nil || string(dec) != string(raw) {
			t.Fatalf("trial %d: base64 round-trip mismatch", i)
		}

		// Empty / header-only must fail.
		if _, err := pemBody("-----BEGIN " + hdr + "-----\n  \t \n-----END " + hdr + "-----"); err == nil {
			t.Fatalf("trial %d: empty PEM body accepted", i)
		}

		// Invalid base64 must fail.
		bad := "!" + b64 + "@@@"
		if _, err := pemBody(bad); err == nil {
			t.Fatalf("trial %d: invalid base64 %q accepted", i, bad)
		}
	}
}

func TestPropHostOnly(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x4c3ea18b, 0xe0cb0feb))
	const trials = 300
	for i := range trials {
		var addr netip.Addr
		var bits int
		if rng.IntN(2) == 0 {
			var b [4]byte
			for j := range b {
				b[j] = byte(rng.IntN(256))
			}
			addr = netip.AddrFrom4(b)
			bits = rng.IntN(33)
		} else {
			var b [16]byte
			for j := range b {
				b[j] = byte(rng.IntN(256))
			}
			addr = netip.AddrFrom16(b)
			bits = rng.IntN(129)
		}
		want := addr.String()

		// Bare IP with random surrounding whitespace.
		got, err := hostOnly(" \t" + want + " \n")
		if err != nil || got != want {
			t.Fatalf("trial %d: bare addr hostOnly(%q) = (%q, %v), want %q", i, want, got, err, want)
		}

		// CIDR prefix with random mask.
		cidr := fmt.Sprintf(" %s/%d ", want, bits)
		got, err = hostOnly(cidr)
		if err != nil || got != want {
			t.Fatalf("trial %d: cidr hostOnly(%q) = (%q, %v), want %q", i, cidr, got, err, want)
		}
		if strings.Contains(got, "/") {
			t.Fatalf("trial %d: hostOnly(%q) retained mask: %q", i, cidr, got)
		}

		// Garbage inputs must fail.
		garbage := []string{"", "   ", "not-an-ip", "1.2.3.4/33", "2001:db8::1/129", "1.2.3.4:443", "fe80::1%eth0", fmt.Sprintf("bad-%d", rng.IntN(1000))}
		g := garbage[rng.IntN(len(garbage))]
		if _, err := hostOnly(g); err == nil {
			t.Fatalf("trial %d: garbage %q accepted", i, g)
		}
	}
}
