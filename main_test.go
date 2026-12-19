package main

import (
	"strings"
	"testing"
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

func TestRunExitCodes(t *testing.T) {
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			if code := run(tt.args, &stdout, &stderr); code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) || (tt.wantStdout == "" && stdout.Len() != 0) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) || (tt.wantStderr == "" && stderr.Len() != 0) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}
