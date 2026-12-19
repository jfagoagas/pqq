package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/jfagoagas/pqq/internal/probe"
)

func TestVersion(t *testing.T) {
	defer func(v, c, d string) { version, commit, date = v, c, d }(version, commit, date)

	version, commit, date = "0.1.0", "abc123", "2026-12-19T10:00:00Z"
	if buildVersion() != "0.1.0" {
		t.Errorf("ldflags version ignored: %q", buildVersion())
	}
	if s := versionString(); !strings.HasPrefix(s, "pqq 0.1.0 (go") || !strings.Contains(s, "commit abc123") {
		t.Errorf("versionString = %q", s)
	}

	// Test binaries have no module version, so this falls back to "dev".
	version, commit = "dev", ""
	if buildVersion() != "dev" {
		t.Errorf("buildVersion = %q", buildVersion())
	}
}

// fakeScan replaces the network scan: the verdict comes from the host name.
func fakeScan(t *testing.T) {
	t.Helper()
	orig := scanTarget
	t.Cleanup(func() { scanTarget = orig })
	hybrid := probe.LookupGroup(0x11EC)
	classical := probe.LookupGroup(0x001D)
	scanTarget = func(_ context.Context, target probe.Target, _ probe.Options) probe.Result {
		res := probe.Result{Target: target.String()}
		switch target.Host {
		case "ready.test":
			res.Verdict = probe.Ready
			res.Handshake = &probe.Handshake{VersionName: "TLS 1.3", Group: hybrid}
			res.Groups = []probe.GroupResult{{Group: hybrid, Support: probe.Supported}}
		case "capable.test":
			res.Verdict = probe.Capable
			res.Handshake = &probe.Handshake{VersionName: "TLS 1.3", Group: classical}
			res.Groups = []probe.GroupResult{
				{Group: hybrid, Support: probe.Supported},
				{Group: probe.LookupGroup(0x0201), Support: probe.Supported},
				{Group: classical, Support: probe.Supported},
			}
		case "old.test":
			res.Verdict = probe.Blocked
			res.Handshake = &probe.Handshake{VersionName: "TLS 1.2"} // RSA key transport: no group
		default:
			res.Verdict, res.Error = probe.Failed, "connection refused"
		}
		return res
	}
}

func runCLI(t *testing.T, input string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	orig := stdin
	t.Cleanup(func() { stdin = orig })
	stdin = strings.NewReader(input)
	var out, errOut strings.Builder
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunExitCodes(t *testing.T) {
	fakeScan(t)
	tests := []struct {
		name       string
		args       []string
		code       int
		wantStdout string
		wantStderr string
	}{
		{"no arguments", nil, 2, "", "Usage:"},
		{"help", []string{"help"}, 0, "Usage:", ""},
		{"version", []string{"version"}, 0, "pqq ", ""},
		{"unknown command", []string{"bogus"}, 2, "", `unknown command "bogus"`},
		{"scan help", []string{"scan", "-h"}, 0, "Verdicts:", ""},
		{"scan without targets", []string{"scan"}, 2, "", "no targets"},
		{"scan with a bad flag", []string{"scan", "-nope", "ready.test"}, 2, "", "flag provided but not defined"},
		{"scan with a bad output", []string{"scan", "-o", "xml", "ready.test"}, 2, "", `-o "xml"`},
		{"scan with a bad timeout", []string{"scan", "-timeout", "0s", "ready.test"}, 2, "", "-timeout"},
		{"scan with a bad concurrency", []string{"scan", "-c", "0", "ready.test"}, 2, "", "-c must"},
		{"scan with a bad target", []string{"scan", "http://ready.test"}, 2, "", "only https"},
		{"scan ok", []string{"scan", "ready.test", "old.test"}, 0, "ready.test:443", ""},
		{"scan with a failed target", []string{"scan", "ready.test", "down.test"}, 1, "connection refused", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, "", tt.args...)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if !strings.Contains(stdout, tt.wantStdout) || (tt.wantStdout == "" && stdout != "") {
				t.Errorf("stdout = %q, want it to contain %q", stdout, tt.wantStdout)
			}
			if !strings.Contains(stderr, tt.wantStderr) || (tt.wantStderr == "" && stderr != "") {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantStderr)
			}
		})
	}
}

func TestScanInterrupted(t *testing.T) {
	fakeScan(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := run(ctx, []string{"scan", "ready.test"}, io.Discard, io.Discard); code != 130 {
		t.Errorf("exit code = %d, want 130", code)
	}
}

func TestScanTable(t *testing.T) {
	fakeScan(t)
	_, stdout, _ := runCLI(t, "", "scan", "ready.test", "capable.test:8443", "old.test", "down.test")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	want := [][]string{
		{"TARGET", "VERDICT", "TLS", "NEGOTIATED", "PQ", "GROUPS", "SUPPORTED"},
		{"ready.test:443", "ready", "TLS", "1.3", "X25519MLKEM768", "X25519MLKEM768"},
		{"capable.test:8443", "capable", "TLS", "1.3", "x25519", "X25519MLKEM768,", "MLKEM768"},
		{"old.test:443", "blocked", "TLS", "1.2", "-", "-"},
		{"down.test:443", "error", "-", "-", "connection", "refused"},
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d lines, want %d:\n%s", len(lines), len(want), stdout)
	}
	for i, line := range lines {
		if got := strings.Fields(line); strings.Join(got, " ") != strings.Join(want[i], " ") {
			t.Errorf("line %d = %q, want %q", i, got, want[i])
		}
	}
}

func TestScanJSON(t *testing.T) {
	fakeScan(t)
	_, stdout, _ := runCLI(t, "", "scan", "-o", "json", "capable.test", "down.test")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want one object per target:\n%s", len(lines), stdout)
	}
	var first struct {
		Target    string `json:"target"`
		Verdict   string `json:"verdict"`
		Handshake struct {
			Version string `json:"version"`
			Group   struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
				Kind string `json:"kind"`
			} `json:"group"`
		} `json:"handshake"`
		Groups []struct {
			Group   struct{ Name string } `json:"group"`
			Support string                `json:"support"`
		} `json:"groups"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.Target != "capable.test:443" || first.Verdict != "capable" ||
		first.Handshake.Version != "TLS 1.3" || first.Handshake.Group.ID != 0x001D ||
		first.Handshake.Group.Kind != "classical" || len(first.Groups) != 3 ||
		first.Groups[0].Group.Name != "X25519MLKEM768" || first.Groups[0].Support != "supported" {
		t.Errorf("first object = %+v", first)
	}
	var second map[string]any
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if second["verdict"] != "error" || second["error"] != "connection refused" {
		t.Errorf("second object = %v", second)
	}
	if _, ok := second["handshake"]; ok {
		t.Errorf("a failed target has a handshake: %v", second)
	}
}

func TestScanTargetsFromStdin(t *testing.T) {
	fakeScan(t)
	input := "# inventory\nready.test\n\n  old.test:8443  \n"
	code, stdout, stderr := runCLI(t, input, "scan", "capable.test", "-")
	if code != 0 || stderr != "" {
		t.Fatalf("code = %d, stderr = %q", code, stderr)
	}
	// Order: arguments as given, with stdin where "-" was.
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n")[1:] {
		got = append(got, strings.Fields(line)[0])
	}
	if want := "capable.test:443 ready.test:443 old.test:8443"; strings.Join(got, " ") != want {
		t.Errorf("targets = %v, want %s", got, want)
	}

	if code, _, stderr := runCLI(t, "\n# nothing\n", "scan", "-"); code != 2 || !strings.Contains(stderr, "no targets") {
		t.Errorf("empty stdin: code = %d, stderr = %q", code, stderr)
	}
}

func TestTUICommand(t *testing.T) {
	fakeScan(t)
	orig := runProgram
	t.Cleanup(func() { runProgram = orig })
	var started []tea.Model
	runProgram = func(_ context.Context, m tea.Model) error {
		started = append(started, m)
		return nil
	}

	tests := []struct {
		name       string
		args       []string
		code       int
		wantStdout string
		wantStderr string
		starts     bool
	}{
		{"no targets opens the prompt", []string{"tui"}, 0, "", "", true},
		{"targets", []string{"tui", "ready.test", "old.test:8443"}, 0, "", "", true},
		{"help", []string{"tui", "-h"}, 0, "Keys:", "", false},
		{"bad flag", []string{"tui", "-nope"}, 2, "", "flag provided but not defined", false},
		{"bad timeout", []string{"tui", "-timeout", "-1s"}, 2, "", "-timeout", false},
		{"bad concurrency", []string{"tui", "-c", "0"}, 2, "", "-c must", false},
		{"bad target", []string{"tui", "ready.test", "http://x.test"}, 2, "", "only https", false},
		{"stdin is not a target source", []string{"tui", "-"}, 2, "", "not from stdin", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			started = nil
			code, stdout, stderr := runCLI(t, "", tt.args...)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if !strings.Contains(stdout, tt.wantStdout) || (tt.wantStdout == "" && stdout != "") {
				t.Errorf("stdout = %q, want it to contain %q", stdout, tt.wantStdout)
			}
			if !strings.Contains(stderr, tt.wantStderr) || (tt.wantStderr == "" && stderr != "") {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantStderr)
			}
			// A bad command line must be rejected before the terminal is taken over.
			if (len(started) == 1) != tt.starts {
				t.Errorf("program started %d times, want started = %v", len(started), tt.starts)
			}
		})
	}

	// A failing program is a failed command.
	runProgram = func(context.Context, tea.Model) error { return errors.New("no terminal") }
	if code, _, stderr := runCLI(t, "", "tui"); code != 1 || !strings.Contains(stderr, "no terminal") {
		t.Errorf("code = %d, stderr = %q", code, stderr)
	}
	// An interrupted TUI that returned cleanly exits 0, unlike an interrupted scan.
	runProgram = func(context.Context, tea.Model) error { return nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := run(ctx, []string{"tui"}, io.Discard, io.Discard); code != 0 {
		t.Errorf("exit code = %d for a cancelled TUI, want 0", code)
	}
}
