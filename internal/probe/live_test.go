package probe

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLive scans real servers. It only runs with PQQ_LIVE set, and it asserts
// little: what a third party deploys changes without notice. Its use is to
// read the log and see how servers other than crypto/tls answer the probes.
//
//	PQQ_LIVE=1 go test -run TestLive -v ./internal/probe/
//	PQQ_LIVE=1 PQQ_LIVE_TARGETS=example.com,example.org:8443 go test -run TestLive -v ./internal/probe/
func TestLive(t *testing.T) {
	if os.Getenv("PQQ_LIVE") == "" {
		t.Skip("set PQQ_LIVE=1 to scan real servers")
	}
	targets := "cloudflare.com,google.com,github.com,example.org"
	if s := os.Getenv("PQQ_LIVE_TARGETS"); s != "" {
		targets = s
	}
	for _, name := range strings.Split(targets, ",") {
		t.Run(name, func(t *testing.T) {
			target, err := ParseTarget(name)
			if err != nil {
				t.Fatal(err)
			}
			res := Scan(context.Background(), target, Options{Timeout: 15 * time.Second})
			if res.Verdict == Failed {
				t.Fatalf("scan failed: %s", res.Error)
			}
			hs := res.Handshake
			t.Logf("verdict %s: %s, %s, group %s (%s), HelloRetryRequest %v",
				res.Verdict, hs.VersionName, hs.CipherSuite, hs.Group.Name, hs.Group.Kind, hs.HelloRetryRequest)
			for _, c := range hs.Certificates {
				t.Logf("  certificate %s: %s, signed with %s", c.Subject, c.PublicKey, c.SignatureAlgorithm)
			}
			for _, g := range res.Groups {
				t.Logf("  %-26s %-11s %s", g.Group.Name, g.Support, g.Detail)
			}
			// The one invariant: a group that was negotiated is supported.
			for _, g := range res.Groups {
				if g.Group.ID == hs.Group.ID && g.Support != Supported {
					t.Errorf("negotiated %s, but its probe says %s (%s)", g.Group.Name, g.Support, g.Detail)
				}
			}
		})
	}
}
