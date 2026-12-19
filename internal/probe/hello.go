package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// TLS wire constants (RFC 8446).
const (
	recordChangeCipherSpec = 20
	recordAlert            = 21
	recordHandshake        = 22

	msgClientHello = 1
	msgServerHello = 2

	extServerName          = 0
	extSupportedGroups     = 10
	extSignatureAlgorithms = 13
	extSupportedVersions   = 43
	extKeyShare            = 51

	versionTLS10 = 0x0301
	versionTLS12 = 0x0303
	versionTLS13 = 0x0304

	// A record carries at most 2^14 bytes of plaintext; leave room for the
	// expansion a non-compliant peer might add.
	maxRecordLen = 16384 + 2048
	// A ServerHello is a few hundred bytes. Refuse to buffer more than this.
	maxServerHelloLen = 1 << 16
	// Records to read before giving up on seeing a ServerHello.
	maxRecords = 8
)

// helloRetryRequestRandom is the ServerHello.random value that marks the
// message as a HelloRetryRequest (RFC 8446, section 4.1.3).
var helloRetryRequestRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// Signature schemes offered in the probe. The server never gets to sign: it
// only has to find one it could use, so the handshake reaches group selection.
var signatureSchemes = []uint16{
	0x0403, 0x0503, 0x0603, // ecdsa_secp{256,384,521}r1_sha{256,384,512}
	0x0807,                 // ed25519
	0x0804, 0x0805, 0x0806, // rsa_pss_rsae_sha{256,384,512}
	0x0401, 0x0501, 0x0601, // rsa_pkcs1_sha{256,384,512}
}

// TLS 1.3 cipher suites: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305.
var cipherSuites = []uint16{0x1301, 0x1302, 0x1303}

func appendU16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }

func appendU16s(b []byte, vs []uint16) []byte {
	for _, v := range vs {
		b = appendU16(b, v)
	}
	return b
}

// appendVec8 and appendVec16 append body with a 1- or 2-byte length prefix.
// Every body built here is far below the limit; the check keeps a future
// change from silently truncating a length.
func appendVec8(b, body []byte) []byte {
	if len(body) > 0xff {
		panic("probe: vector too long for a 1-byte length")
	}
	return append(append(b, byte(len(body))), body...) //nolint:gosec // G115: length checked above
}

func appendVec16(b, body []byte) []byte {
	if len(body) > 0xffff {
		panic("probe: vector too long for a 2-byte length")
	}
	return append(appendU16(b, uint16(len(body))), body...) //nolint:gosec // G115: length checked above
}

func appendExtension(b []byte, typ uint16, body []byte) []byte {
	return appendVec16(appendU16(b, typ), body)
}

// clientHello returns a TLS 1.3 ClientHello record that lists one group in
// supported_groups and sends no key share for it.
//
// RFC 8446, section 4.2.8 allows an empty key_share "to request group selection
// from the server". A server that supports the group answers with a
// HelloRetryRequest naming it; one that doesn't has no group in common and
// aborts with an alert. Either answer arrives in cleartext, so the probe needs
// no key material and works for groups Go's crypto/tls doesn't implement.
//
// serverName is sent as SNI unless it is empty (an IP address target).
func clientHello(serverName string, group uint16, random, sessionID [32]byte) []byte {
	var ext []byte
	if serverName != "" {
		// server_name_list with one host_name (type 0) entry.
		entry := appendVec16([]byte{0}, []byte(serverName))
		ext = appendExtension(ext, extServerName, appendVec16(nil, entry))
	}
	ext = appendExtension(ext, extSupportedGroups, appendVec16(nil, appendU16(nil, group)))
	ext = appendExtension(ext, extSignatureAlgorithms, appendVec16(nil, appendU16s(nil, signatureSchemes)))
	ext = appendExtension(ext, extSupportedVersions, appendVec8(nil, appendU16(nil, versionTLS13)))
	ext = appendExtension(ext, extKeyShare, appendVec16(nil, nil)) // empty client_shares

	body := appendU16(nil, versionTLS12) // legacy_version
	body = append(body, random[:]...)
	// A 32-byte legacy_session_id is what browsers send (middlebox
	// compatibility mode); some middleboxes drop a ClientHello without one.
	body = appendVec8(body, sessionID[:])
	body = appendVec16(body, appendU16s(nil, cipherSuites))
	body = appendVec8(body, []byte{0}) // legacy_compression_methods: null
	body = appendVec16(body, ext)

	if len(body) > 0xffff {
		panic("probe: ClientHello too long")
	}
	msg := []byte{msgClientHello, 0, byte(len(body) >> 8), byte(len(body))} //nolint:gosec // G115: length checked above
	msg = append(msg, body...)

	// legacy_record_version is 0x0301 on the first record, for the same
	// middlebox reasons.
	rec := appendU16([]byte{recordHandshake}, versionTLS10)
	return appendVec16(rec, msg)
}

// serverHello is the part of a ServerHello or HelloRetryRequest the probe reads.
type serverHello struct {
	retry    bool   // the message is a HelloRetryRequest
	version  uint16 // supported_versions if present, else legacy_version
	group    uint16 // key_share group
	hasGroup bool   // a key_share extension was present
}

// alert is a TLS alert the server sent instead of a ServerHello.
type alert struct{ level, description uint8 }

func (a alert) String() string {
	switch a.description {
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 50:
		return "decode_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 109:
		return "missing_extension"
	case 112:
		return "unrecognized_name"
	}
	return fmt.Sprintf("alert %d", a.description)
}

// reader consumes a byte slice. Every method reports false when the input is
// too short, and never panics: the bytes come from a server we don't trust.
type reader []byte

func (r *reader) take(n int) ([]byte, bool) {
	if n < 0 || len(*r) < n {
		return nil, false
	}
	b := (*r)[:n]
	*r = (*r)[n:]
	return b, true
}

func (r *reader) u8() (uint8, bool) {
	b, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return b[0], true
}

func (r *reader) u16() (uint16, bool) {
	b, ok := r.take(2)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint16(b), true
}

func (r *reader) vec8() (reader, bool) {
	n, ok := r.u8()
	if !ok {
		return nil, false
	}
	b, ok := r.take(int(n))
	return b, ok
}

func (r *reader) vec16() (reader, bool) {
	n, ok := r.u16()
	if !ok {
		return nil, false
	}
	b, ok := r.take(int(n))
	return b, ok
}

var errMalformed = errors.New("malformed ServerHello")

// parseServerHello reads the body of a ServerHello handshake message (without
// its 4-byte header).
func parseServerHello(body []byte) (serverHello, error) {
	r := reader(body)
	var sh serverHello

	legacy, ok := r.u16()
	if !ok {
		return sh, errMalformed
	}
	sh.version = legacy
	random, ok := r.take(32)
	if !ok {
		return sh, errMalformed
	}
	sh.retry = [32]byte(random) == helloRetryRequestRandom
	if _, ok := r.vec8(); !ok { // legacy_session_id_echo
		return sh, errMalformed
	}
	if _, ok := r.take(3); !ok { // cipher_suite, legacy_compression_method
		return sh, errMalformed
	}
	if len(r) == 0 {
		return sh, nil // TLS 1.2 and earlier may send no extensions
	}
	exts, ok := r.vec16()
	if !ok {
		return sh, errMalformed
	}
	for len(exts) > 0 {
		typ, ok1 := exts.u16()
		data, ok2 := exts.vec16()
		if !ok1 || !ok2 {
			return sh, errMalformed
		}
		switch typ {
		case extSupportedVersions:
			if sh.version, ok = data.u16(); !ok {
				return sh, errMalformed
			}
		case extKeyShare:
			// HelloRetryRequest: selected_group. ServerHello: a KeyShareEntry,
			// which starts with the group. The first two bytes are all we read.
			if sh.group, ok = data.u16(); !ok {
				return sh, errMalformed
			}
			sh.hasGroup = true
		}
	}
	return sh, nil
}

// readServerHello reads records from conn until it has a complete ServerHello
// or an alert. Exactly one of the two results is non-nil when err is nil.
func readServerHello(conn net.Conn) (*serverHello, *alert, error) {
	var handshake []byte
	for range maxRecords {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > maxRecordLen {
			return nil, nil, fmt.Errorf("record of %d bytes: not TLS, or not a ServerHello", n)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, nil, err
		}

		switch hdr[0] {
		case recordAlert:
			if len(payload) < 2 {
				return nil, nil, errors.New("malformed alert")
			}
			return nil, &alert{payload[0], payload[1]}, nil
		case recordChangeCipherSpec:
			continue
		case recordHandshake:
			handshake = append(handshake, payload...)
		default:
			return nil, nil, fmt.Errorf("unexpected record type %d: not TLS", hdr[0])
		}

		// A handshake message may span records.
		if len(handshake) < 4 {
			continue
		}
		if handshake[0] != msgServerHello {
			return nil, nil, fmt.Errorf("unexpected handshake message type %d", handshake[0])
		}
		size := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if size > maxServerHelloLen {
			return nil, nil, fmt.Errorf("ServerHello of %d bytes", size)
		}
		if len(handshake) < 4+size {
			continue
		}
		sh, err := parseServerHello(handshake[4 : 4+size])
		if err != nil {
			return nil, nil, err
		}
		return &sh, nil, nil
	}
	return nil, nil, errors.New("no ServerHello in the first records")
}
