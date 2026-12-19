package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// testCert returns a self-signed ECDSA P-256 certificate for localhost.
func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve starts a crypto/tls server on a loopback port and returns its target.
// SNI is "localhost", so the probes exercise the server_name extension.
func serve(t *testing.T, cfg *tls.Config) Target {
	t.Helper()
	cfg.Certificates = []tls.Certificate{testCert(t)}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				// Fails for every group probe: the client hangs up after
				// the HelloRetryRequest or gets an alert.
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return Target{Host: "localhost", Port: port}
}

// dialLoopback sends every connection to 127.0.0.1, whatever "localhost"
// resolves to on the machine running the tests.
func dialLoopback(ctx context.Context, network, addr string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
}

var testOpts = Options{Timeout: 5 * time.Second, Dial: dialLoopback}

func support(t *testing.T, res Result, name string) GroupResult {
	t.Helper()
	for _, g := range res.Groups {
		if g.Group.Name == name {
			return g
		}
	}
	t.Fatalf("group %s was not probed", name)
	return GroupResult{}
}

func TestScanReady(t *testing.T) {
	target := serve(t, &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	res := Scan(context.Background(), target, testOpts)

	if res.Verdict != Ready {
		t.Fatalf("verdict = %s (error %q), want ready", res.Verdict, res.Error)
	}
	if res.Handshake.Group.Name != "X25519MLKEM768" || res.Handshake.VersionName != "TLS 1.3" {
		t.Errorf("handshake = %s with %+v", res.Handshake.VersionName, res.Handshake.Group)
	}
	if len(res.Handshake.Certificates) != 1 || res.Handshake.Certificates[0].PublicKey != "ECDSA P-256" {
		t.Errorf("certificates = %+v", res.Handshake.Certificates)
	}
	if len(res.Groups) != len(Groups) {
		t.Errorf("probed %d groups, want %d", len(res.Groups), len(Groups))
	}
	want := map[string]Support{
		"X25519MLKEM768":        Supported,
		"x25519":                Supported,
		"SecP256r1MLKEM768":     Unsupported, // crypto/tls has it, this server turned it off
		"secp384r1":             Unsupported,
		"MLKEM768":              Unsupported, // not implemented by crypto/tls at all
		"X25519Kyber768Draft00": Unsupported,
	}
	for name, s := range want {
		if got := support(t, res, name); got.Support != s {
			t.Errorf("%s = %s (%s), want %s", name, got.Support, got.Detail, s)
		}
	}
	if pq := res.SupportedPQ(); len(pq) != 1 || pq[0].Name != "X25519MLKEM768" {
		t.Errorf("SupportedPQ = %+v", pq)
	}
}

func TestScanNotReady(t *testing.T) {
	target := serve(t, &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	res := Scan(context.Background(), target, testOpts)

	if res.Verdict != NotReady {
		t.Fatalf("verdict = %s (error %q), want not-ready", res.Verdict, res.Error)
	}
	if res.Handshake.Group.Name != "x25519" {
		t.Errorf("negotiated %+v, want x25519", res.Handshake.Group)
	}
	for _, g := range res.Groups {
		if g.Group.PostQuantum() && g.Support != Unsupported {
			t.Errorf("%s = %s (%s), want unsupported", g.Group.Name, g.Support, g.Detail)
		}
	}
	if got := support(t, res, "secp256r1"); got.Support != Supported {
		t.Errorf("secp256r1 = %s (%s), want supported", got.Support, got.Detail)
	}
}

func TestScanBlocked(t *testing.T) {
	target := serve(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	res := Scan(context.Background(), target, testOpts)

	if res.Verdict != Blocked {
		t.Fatalf("verdict = %s (error %q), want blocked", res.Verdict, res.Error)
	}
	if res.Handshake.VersionName != "TLS 1.2" {
		t.Errorf("version = %s", res.Handshake.VersionName)
	}
	if res.Groups != nil {
		t.Errorf("probed groups on a TLS 1.2 server: %+v", res.Groups)
	}
}

func TestScanFailed(t *testing.T) {
	// A listener that is closed right away: the port refuses connections.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()

	res := Scan(context.Background(), Target{Host: "localhost", Port: port}, testOpts)
	if res.Verdict != Failed || res.Error == "" {
		t.Errorf("verdict = %s, error = %q", res.Verdict, res.Error)
	}
}

// A server that accepts the connection and then says nothing: the group probe
// must give up at the timeout and report Unknown, not hang.
func TestProbeGroupTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	opts := Options{Timeout: 200 * time.Millisecond, Dial: dialLoopback}.withDefaults()
	start := time.Now()
	got := probeGroup(context.Background(), Target{Host: "localhost", Port: port}, Groups[0], opts)
	if got.Support != Unknown || got.Detail == "" {
		t.Errorf("got %+v, want unknown with a reason", got)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("took %s with a 200ms timeout", elapsed)
	}
}

func TestClassify(t *testing.T) {
	hybrid, pure, classical := Groups[0], LookupGroup(0x0201), LookupGroup(0x001D)
	obsolete := LookupGroup(0x6399)
	tests := []struct {
		name       string
		negotiated Group
		groups     []GroupResult
		want       Verdict
	}{
		{"negotiates hybrid", hybrid, nil, Ready},
		{"negotiates pure ML-KEM", pure, nil, Ready},
		{"supports hybrid, negotiates classical", classical,
			[]GroupResult{{hybrid, Supported, ""}, {classical, Supported, ""}}, Capable},
		{"no post-quantum group", classical,
			[]GroupResult{{hybrid, Unsupported, ""}, {pure, Unsupported, ""}, {classical, Supported, ""}}, NotReady},
		{"only the obsolete Kyber draft", classical,
			[]GroupResult{{hybrid, Unsupported, ""}, {obsolete, Supported, ""}}, NotReady},
		{"a post-quantum probe got no answer", classical,
			[]GroupResult{{hybrid, Unsupported, ""}, {pure, Unknown, "timeout"}}, Inconclusive},
		{"an unknown classical probe doesn't matter", classical,
			[]GroupResult{{hybrid, Unsupported, ""}, {classical, Unknown, "timeout"}}, NotReady},
		{"supported wins over unknown", classical,
			[]GroupResult{{pure, Unknown, "timeout"}, {hybrid, Supported, ""}}, Capable},
		{"negotiated group not in the table", Group{ID: 0xFFFF},
			[]GroupResult{{hybrid, Unsupported, ""}}, NotReady},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classify(&Handshake{Group: tt.negotiated}, tt.groups); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestGroupsTable(t *testing.T) {
	ids, names := map[uint16]bool{}, map[string]bool{}
	for _, g := range Groups {
		if ids[g.ID] || names[g.Name] {
			t.Errorf("duplicate group %+v", g)
		}
		ids[g.ID], names[g.Name] = true, true
	}
	// The hybrids crypto/tls implements must have the same codepoints here.
	for id, name := range map[tls.CurveID]string{
		tls.X25519MLKEM768:     "X25519MLKEM768",
		tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
		tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
		tls.X25519:             "x25519",
		tls.CurveP256:          "secp256r1",
	} {
		if g := LookupGroup(uint16(id)); g.Name != name {
			t.Errorf("LookupGroup(%d) = %q, want %q", id, g.Name, name)
		}
	}
	if g := LookupGroup(0xFFFF); g.Name != "" || g.PostQuantum() {
		t.Errorf("unknown group = %+v", g)
	}
}

func TestParseTarget(t *testing.T) {
	ok := map[string]Target{
		"example.com":                  {"example.com", "443"},
		" example.com. ":               {"example.com", "443"},
		"example.com:8443":             {"example.com", "8443"},
		"https://example.com/path?q=1": {"example.com", "443"},
		"https://example.com:8443/":    {"example.com", "8443"},
		"192.0.2.1":                    {"192.0.2.1", "443"},
		"192.0.2.1:8443":               {"192.0.2.1", "8443"},
		"2001:db8::1":                  {"2001:db8::1", "443"},
		"[2001:db8::1]":                {"2001:db8::1", "443"},
		"[2001:db8::1]:8443":           {"2001:db8::1", "8443"},
		"https://[2001:db8::1]:8443/x": {"2001:db8::1", "8443"},
	}
	for in, want := range ok {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "  ", "http://example.com", "example.com:0", "example.com:70000",
		"example.com:https", "exa mple.com", "example.com/path", "user@example.com",
		"a:b:c", "https://",
	} {
		if got, err := ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q) = %+v, want an error", in, got)
		}
	}

	if got := (Target{"2001:db8::1", "443"}).Addr(); got != "[2001:db8::1]:443" {
		t.Errorf("Addr = %q", got)
	}
	if got := (Target{"192.0.2.1", "443"}).serverName(); got != "" {
		t.Errorf("serverName for an IP = %q, want none", got)
	}
}
