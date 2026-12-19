// Package probe checks whether a TLS listener can negotiate a post-quantum key
// exchange.
//
// A scan makes two kinds of connection:
//
//   - One full handshake with crypto/tls and its default settings. It tells
//     what a modern client gets: protocol version, negotiated group, and the
//     certificate chain (encrypted in TLS 1.3, so it needs a real handshake).
//   - One raw ClientHello per group in [Groups], which lists that group alone
//     and sends no key share. The server's cleartext answer says whether it
//     supports the group. See clientHello.
package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"sync"
	"time"
)

// Verdict is the post-quantum readiness of one listener. It is decided by the
// key exchange alone: a session recorded today can be decrypted later, while a
// signature can only be forged at connection time.
type Verdict string

const (
	// Ready: a modern client negotiates a post-quantum group.
	Ready Verdict = "ready"
	// Capable: the server supports a post-quantum group, but a modern client
	// that offers one still ends up with a classical group.
	Capable Verdict = "capable"
	// NotReady: TLS 1.3 without any post-quantum group.
	NotReady Verdict = "not-ready"
	// Blocked: TLS 1.2 at most. Post-quantum key exchange needs TLS 1.3 first.
	Blocked Verdict = "blocked"
	// Inconclusive: a classical group was negotiated and some post-quantum
	// probes got no clear answer, so support can't be ruled out.
	Inconclusive Verdict = "inconclusive"
	// Failed: the listener could not be scanned at all.
	Failed Verdict = "error"
)

// Support is the answer to one group probe.
type Support string

const (
	Supported   Support = "supported"
	Unsupported Support = "unsupported"
	// Unknown: the server answered with something other than a
	// HelloRetryRequest or a "no common group" alert, or didn't answer.
	Unknown Support = "unknown"
)

// GroupResult is the outcome of probing one group.
type GroupResult struct {
	Group   Group   `json:"group"`
	Support Support `json:"support"`
	// Detail says why, for Unsupported and Unknown: the alert or the error.
	Detail string `json:"detail,omitempty"`
}

// Certificate is the part of a certificate that matters for post-quantum
// authentication: its key and how its issuer signed it.
type Certificate struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	PublicKey          string `json:"public_key"`
	SignatureAlgorithm string `json:"signature_algorithm"`
}

// Handshake is what a default crypto/tls client negotiated.
type Handshake struct {
	Version     uint16 `json:"-"`
	VersionName string `json:"version"`
	CipherSuite string `json:"cipher_suite"`
	// Group is the negotiated key exchange group. Its name and kind are empty
	// for a group that is not in [Groups], and ID is 0 when the handshake had
	// no (EC)DHE key exchange, as with TLS 1.2 RSA key transport.
	Group Group `json:"group"`
	// HelloRetryRequest: the server asked for another key share before
	// answering, which costs a round trip.
	HelloRetryRequest bool          `json:"hello_retry_request"`
	Certificates      []Certificate `json:"certificates"`
}

// Result is the scan of one target.
type Result struct {
	Target    string        `json:"target"`
	Verdict   Verdict       `json:"verdict"`
	Handshake *Handshake    `json:"handshake,omitempty"`
	Groups    []GroupResult `json:"groups,omitempty"`
	Error     string        `json:"error,omitempty"`
}

// SupportedPQ returns the post-quantum groups the server supports.
func (r Result) SupportedPQ() []Group {
	var out []Group
	for _, g := range r.Groups {
		if g.Support == Supported && g.Group.PostQuantum() {
			out = append(out, g.Group)
		}
	}
	return out
}

// DialFunc opens the TCP connection for a probe.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Options configure a scan. The zero value is usable.
type Options struct {
	// Timeout bounds each connection, from dial to the last byte read.
	// Zero means 10 seconds.
	Timeout time.Duration
	// Groups to probe. Nil means [Groups].
	Groups []Group
	// Parallel is how many group probes run at once against the target.
	// Zero means 4.
	Parallel int
	// Dial replaces the default dialer.
	Dial DialFunc
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Groups == nil {
		o.Groups = Groups
	}
	if o.Parallel <= 0 {
		o.Parallel = 4
	}
	if o.Dial == nil {
		o.Dial = (&net.Dialer{}).DialContext
	}
	return o
}

// Scan checks one target. It always returns a Result: a target that can't be
// scanned has the verdict Failed and the reason in Error.
func Scan(ctx context.Context, t Target, opts Options) Result {
	opts = opts.withDefaults()
	res := Result{Target: t.String()}

	hs, err := handshake(ctx, t, opts)
	if err != nil {
		res.Verdict, res.Error = Failed, err.Error()
		return res
	}
	res.Handshake = hs
	if hs.Version < tls.VersionTLS13 {
		// The group probes are TLS 1.3 ClientHellos: nothing to learn here.
		res.Verdict = Blocked
		return res
	}

	res.Groups = make([]GroupResult, len(opts.Groups))
	sem := make(chan struct{}, opts.Parallel)
	var wg sync.WaitGroup
	for i, g := range opts.Groups {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res.Groups[i] = probeGroup(ctx, t, g, opts)
		}()
	}
	wg.Wait()

	res.Verdict = classify(hs, res.Groups)
	return res
}

// classify decides the verdict for a TLS 1.3 listener.
func classify(hs *Handshake, groups []GroupResult) Verdict {
	if hs.Group.PostQuantum() {
		return Ready
	}
	unknown := false
	for _, g := range groups {
		if !g.Group.PostQuantum() {
			continue
		}
		switch g.Support {
		case Supported:
			return Capable
		case Unknown:
			unknown = true
		case Unsupported:
		}
	}
	if unknown {
		return Inconclusive
	}
	return NotReady
}

// handshake completes a TLS handshake with crypto/tls defaults, which offer the
// hybrid post-quantum groups first (Go 1.26: X25519MLKEM768, SecP256r1MLKEM768,
// SecP384r1MLKEM1024).
func handshake(ctx context.Context, t Target, opts Options) (*Handshake, error) {
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	conn, err := opts.Dial(ctx, "tcp", t.Addr())
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	cfg := &tls.Config{
		ServerName: t.Host,
		// pqq reports how a server is configured. It sends nothing over the
		// connection and trusts nothing it reads, and a listener with an
		// expired or private-CA certificate still has to be scanned.
		InsecureSkipVerify: true, //nolint:gosec // G402: see the comment above
		// Accept old protocol versions so that a TLS 1.0 server is reported as
		// Blocked instead of failing the handshake.
		MinVersion: tls.VersionTLS10,
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	state := tc.ConnectionState()

	hs := &Handshake{
		Version:           state.Version,
		VersionName:       tls.VersionName(state.Version),
		CipherSuite:       tls.CipherSuiteName(state.CipherSuite),
		Group:             LookupGroup(uint16(state.CurveID)),
		HelloRetryRequest: state.HelloRetryRequest,
	}
	for _, cert := range state.PeerCertificates {
		hs.Certificates = append(hs.Certificates, Certificate{
			Subject:            cert.Subject.String(),
			Issuer:             cert.Issuer.String(),
			PublicKey:          describeKey(cert),
			SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		})
	}
	return hs, nil
}

func describeKey(cert *x509.Certificate) string {
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return cert.PublicKeyAlgorithm.String()
}

// probeGroup asks the server whether it supports one group.
func probeGroup(ctx context.Context, t Target, g Group, opts Options) GroupResult {
	res := GroupResult{Group: g, Support: Unknown}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	conn, err := opts.Dial(ctx, "tcp", t.Addr())
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// Closing the connection is what interrupts a blocked read on cancel.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var random, sessionID [32]byte
	_, _ = rand.Read(random[:]) // crypto/rand.Read never fails (Go 1.24+)
	_, _ = rand.Read(sessionID[:])

	if _, err := conn.Write(clientHello(t.serverName(), g.ID, random, sessionID)); err != nil {
		res.Detail = err.Error()
		return res
	}
	sh, al, err := readServerHello(conn)
	switch {
	case err != nil:
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		res.Detail = err.Error()
	case al != nil:
		res.Detail = al.String()
		// handshake_failure and insufficient_security are how a server says
		// "no group in common" (RFC 8446, section 4.1.1). Any other alert
		// means it rejected the ClientHello for another reason.
		if al.description == 40 || al.description == 71 {
			res.Support = Unsupported
		}
	case sh.version != versionTLS13:
		res.Detail = "the server answered with " + tls.VersionName(sh.version)
	case !sh.hasGroup || sh.group != g.ID:
		res.Detail = "the server selected another group"
	case !sh.retry:
		// A ServerHello needs a key share from us, and none was sent.
		res.Detail = "ServerHello without a key share from the client"
	default:
		res.Support = Supported
	}
	return res
}
