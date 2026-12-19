package probe

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// buildServerHello returns a ServerHello handshake message with its 4-byte
// header.
func buildServerHello(random [32]byte, exts []byte) []byte {
	body := appendU16(nil, versionTLS12)
	body = append(body, random[:]...)
	body = appendVec8(body, make([]byte, 32)) // session id echo
	body = appendU16(body, 0x1301)
	body = append(body, 0) // compression
	if exts != nil {
		body = appendVec16(body, exts)
	}
	return append([]byte{msgServerHello, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func record(typ byte, payload []byte) []byte {
	return appendVec16(appendU16([]byte{typ}, versionTLS12), payload)
}

func retryExtensions(group uint16) []byte {
	exts := appendExtension(nil, extSupportedVersions, appendU16(nil, versionTLS13))
	return appendExtension(exts, extKeyShare, appendU16(nil, group))
}

func TestClientHelloLayout(t *testing.T) {
	var random, session [32]byte
	random[0], session[0] = 0xAA, 0xBB
	rec := clientHello("example.com", 0x11EC, random, session)

	if rec[0] != recordHandshake || binary.BigEndian.Uint16(rec[1:]) != versionTLS10 {
		t.Fatalf("record header = % x", rec[:5])
	}
	if n := int(binary.BigEndian.Uint16(rec[3:])); n != len(rec)-5 {
		t.Fatalf("record length %d, payload %d", n, len(rec)-5)
	}
	msg := rec[5:]
	if msg[0] != msgClientHello {
		t.Fatalf("handshake type = %d", msg[0])
	}
	if n := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]); n != len(msg)-4 {
		t.Fatalf("handshake length %d, body %d", n, len(msg)-4)
	}

	// Walk the body with the same reader the ServerHello parser uses.
	r := reader(msg[4:])
	if v, _ := r.u16(); v != versionTLS12 {
		t.Errorf("legacy_version = %#x", v)
	}
	if got, _ := r.take(32); !bytes.Equal(got, random[:]) {
		t.Error("random not echoed")
	}
	if sid, _ := r.vec8(); !bytes.Equal(sid, session[:]) {
		t.Error("session id not echoed")
	}
	if suites, _ := r.vec16(); len(suites) != 6 {
		t.Errorf("cipher suites = % x", suites)
	}
	if comp, _ := r.vec8(); !bytes.Equal(comp, []byte{0}) {
		t.Errorf("compression = % x", comp)
	}
	exts, ok := r.vec16()
	if !ok || len(r) != 0 {
		t.Fatalf("extensions don't fill the body: ok=%v, %d bytes left", ok, len(r))
	}
	got := map[uint16][]byte{}
	for len(exts) > 0 {
		typ, _ := exts.u16()
		data, ok := exts.vec16()
		if !ok {
			t.Fatal("truncated extension")
		}
		got[typ] = data
	}
	if want := []byte{0, 2, 0x11, 0xEC}; !bytes.Equal(got[extSupportedGroups], want) {
		t.Errorf("supported_groups = % x, want % x", got[extSupportedGroups], want)
	}
	if want := []byte{0, 0}; !bytes.Equal(got[extKeyShare], want) {
		t.Errorf("key_share = % x, want an empty list", got[extKeyShare])
	}
	if want := []byte{2, 3, 4}; !bytes.Equal(got[extSupportedVersions], want) {
		t.Errorf("supported_versions = % x, want TLS 1.3 only", got[extSupportedVersions])
	}
	sni := append([]byte{0, 14, 0, 0, 11}, "example.com"...)
	if !bytes.Equal(got[extServerName], sni) {
		t.Errorf("server_name = % x", got[extServerName])
	}

	// No SNI for an IP address target.
	if bytes.Contains(clientHello("", 0x11EC, random, session), []byte("example.com")) {
		t.Error("server_name sent without a name")
	}
}

func TestParseServerHello(t *testing.T) {
	retry := buildServerHello(helloRetryRequestRandom, retryExtensions(0x11EC))[4:]
	sh, err := parseServerHello(retry)
	if err != nil {
		t.Fatal(err)
	}
	if !sh.retry || sh.version != versionTLS13 || !sh.hasGroup || sh.group != 0x11EC {
		t.Errorf("HelloRetryRequest parsed as %+v", sh)
	}

	// A TLS 1.2 ServerHello: no extensions at all.
	sh, err = parseServerHello(buildServerHello([32]byte{1}, nil)[4:])
	if err != nil {
		t.Fatal(err)
	}
	if sh.retry || sh.version != versionTLS12 || sh.hasGroup {
		t.Errorf("TLS 1.2 ServerHello parsed as %+v", sh)
	}

	// Every truncation of a valid message is an error or a shorter valid
	// message, never a panic.
	for n := range len(retry) {
		_, _ = parseServerHello(retry[:n])
	}
	if _, err := parseServerHello(retry[:40]); err == nil {
		t.Error("accepted a ServerHello cut inside the session id")
	}
}

func FuzzParseServerHello(f *testing.F) {
	f.Add(buildServerHello(helloRetryRequestRandom, retryExtensions(0x11EC))[4:])
	f.Add(buildServerHello([32]byte{1}, nil)[4:])
	f.Add([]byte{})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = parseServerHello(data) // must not panic
	})
}

// respond runs readServerHello against a peer that writes the given chunks.
func respond(t *testing.T, chunks ...[]byte) (*serverHello, *alert, error) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		defer server.Close()
		for _, c := range chunks {
			if _, err := server.Write(c); err != nil {
				return
			}
		}
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	return readServerHello(client)
}

func TestReadServerHello(t *testing.T) {
	msg := buildServerHello(helloRetryRequestRandom, retryExtensions(0x0201))

	t.Run("one record", func(t *testing.T) {
		sh, al, err := respond(t, record(recordHandshake, msg))
		if err != nil || al != nil || sh == nil || sh.group != 0x0201 || !sh.retry {
			t.Errorf("got %+v, %v, %v", sh, al, err)
		}
	})
	t.Run("message split across records", func(t *testing.T) {
		sh, _, err := respond(t,
			record(recordHandshake, msg[:3]), // not even a full header
			record(recordHandshake, msg[3:20]),
			record(recordHandshake, msg[20:]))
		if err != nil || sh == nil || sh.group != 0x0201 {
			t.Errorf("got %+v, %v", sh, err)
		}
	})
	t.Run("change_cipher_spec first", func(t *testing.T) {
		sh, _, err := respond(t, record(recordChangeCipherSpec, []byte{1}), record(recordHandshake, msg))
		if err != nil || sh == nil {
			t.Errorf("got %+v, %v", sh, err)
		}
	})
	t.Run("alert", func(t *testing.T) {
		sh, al, err := respond(t, record(recordAlert, []byte{2, 40}))
		if err != nil || sh != nil || al == nil || al.String() != "handshake_failure" {
			t.Errorf("got %+v, %v, %v", sh, al, err)
		}
	})

	bad := map[string][]byte{
		"not TLS":             []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"closed":              nil,
		"truncated record":    record(recordHandshake, msg)[:20],
		"short alert":         record(recordAlert, []byte{2}),
		"another message":     record(recordHandshake, []byte{11, 0, 0, 1, 0}),
		"oversized handshake": record(recordHandshake, []byte{msgServerHello, 0xFF, 0xFF, 0xFF}),
		"malformed body":      record(recordHandshake, []byte{msgServerHello, 0, 0, 2, 3, 3}),
		"oversized record":    {recordHandshake, 3, 3, 0xFF, 0xFF},
	}
	for name, data := range bad {
		t.Run(name, func(t *testing.T) {
			if sh, al, err := respond(t, data); err == nil {
				t.Errorf("got %+v, %v, want an error", sh, al)
			}
		})
	}
}
