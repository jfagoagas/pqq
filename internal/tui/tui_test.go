package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/jfagoagas/pqq/internal/probe"
)

var (
	hybrid    = probe.LookupGroup(0x11EC)
	pure      = probe.LookupGroup(0x0202)
	obsolete  = probe.LookupGroup(0x6399)
	classical = probe.LookupGroup(0x001D)
)

// fakeScan decides the result from the host name, so a test reads like its
// targets: ready.test, capable.test, notready.test, old.test, anything else fails.
func fakeScan(_ context.Context, t probe.Target) probe.Result {
	res := probe.Result{Target: t.String()}
	certs := []probe.Certificate{
		{Subject: "CN=" + t.Host, Issuer: "CN=Test CA", PublicKey: "ECDSA P-256", SignatureAlgorithm: "ECDSA-SHA256"},
		{Subject: "CN=Test CA", Issuer: "CN=Test Root", PublicKey: "ECDSA P-384", SignatureAlgorithm: "SHA256-RSA"},
	}
	tls13 := func(g probe.Group) *probe.Handshake {
		return &probe.Handshake{VersionName: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", Group: g, Certificates: certs}
	}
	switch t.Host {
	case "ready.test":
		res.Verdict, res.Handshake = probe.Ready, tls13(hybrid)
		res.Groups = []probe.GroupResult{
			{Group: hybrid, Support: probe.Supported},
			{Group: pure, Support: probe.Supported},
			{Group: obsolete, Support: probe.Unsupported, Detail: "handshake_failure"},
			{Group: classical, Support: probe.Supported},
		}
	case "capable.test":
		res.Verdict, res.Handshake = probe.Capable, tls13(classical)
		res.Handshake.HelloRetryRequest = true
		res.Groups = []probe.GroupResult{{Group: hybrid, Support: probe.Supported}, {Group: classical, Support: probe.Supported}}
	case "notready.test":
		res.Verdict, res.Handshake = probe.NotReady, tls13(classical)
		res.Groups = []probe.GroupResult{
			{Group: hybrid, Support: probe.Unsupported, Detail: "handshake_failure"},
			{Group: pure, Support: probe.Unknown, Detail: "i/o timeout"},
			{Group: classical, Support: probe.Supported},
		}
	case "old.test":
		res.Verdict = probe.Blocked
		res.Handshake = &probe.Handshake{VersionName: "TLS 1.2", CipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256", Certificates: certs[:1]}
	default:
		res.Verdict, res.Error = probe.Failed, "connection refused"
	}
	return res
}

func target(t *testing.T, s string) probe.Target {
	t.Helper()
	pt, err := probe.ParseTarget(s)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

func newTestModel(t *testing.T, targets ...string) *Model {
	t.Helper()
	o := Options{Scan: fakeScan}
	for _, s := range targets {
		o.Targets = append(o.Targets, target(t, s))
	}
	m := New(context.Background(), o)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 34})
	return m
}

// finish runs scan commands and feeds their results back, including the scans
// each result starts, until nothing is queued.
func finish(t *testing.T, m *Model, cmds ...tea.Cmd) {
	t.Helper()
	for len(cmds) > 0 {
		cmd := cmds[0]
		cmds = cmds[1:]
		if cmd == nil {
			continue
		}
		switch msg := cmd().(type) {
		case tea.BatchMsg:
			cmds = append(cmds, msg...)
		case scanDoneMsg:
			_, next := m.Update(msg)
			cmds = append(cmds, next)
		}
	}
}

// scanAll starts every queued scan and finishes it.
func scanAll(t *testing.T, m *Model) {
	t.Helper()
	finish(t, m, m.startScans()...)
}

func key(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	}
	r := []rune(s)
	return tea.KeyPressMsg{Code: r[0], Text: s}
}

func press(m *Model, keys ...string) tea.Cmd {
	var cmd tea.Cmd
	for _, k := range keys {
		_, cmd = m.Update(key(k))
	}
	return cmd
}

func typeText(m *Model, s string) {
	for _, r := range s {
		m.Update(key(string(r)))
	}
}

// view is the screen without colors.
func view(m *Model) string { return ansi.Strip(m.render()) }

func column(m *Model, col int) []string {
	var out []string
	for _, r := range m.rows {
		out = append(out, ansi.Strip(r[col]))
	}
	return out
}

func wantView(t *testing.T, m *Model, wants ...string) {
	t.Helper()
	v := view(m)
	for _, w := range wants {
		if !strings.Contains(v, w) {
			t.Errorf("view is missing %q:\n%s", w, v)
		}
	}
}

func TestScanFillsTable(t *testing.T) {
	m := newTestModel(t, "ready.test", "capable.test:8443", "old.test", "down.test")
	wantView(t, m, "queued", "scanning: 0 of 4 targets done")

	scanAll(t, m)
	if got := strings.Join(column(m, 1), " "); got != "ready capable blocked error" {
		t.Errorf("verdicts = %q", got)
	}
	if got := strings.Join(column(m, 0), " "); got != "ready.test:443 capable.test:8443 old.test:443 down.test:443" {
		t.Errorf("targets = %q", got)
	}
	wantView(t, m,
		"4 targets scanned",
		"1 ready · 1 capable · 1 blocked · 1 error", // header counts, in a fixed order
		"X25519MLKEM768, MLKEM1024",                 // PQ groups of ready.test
		"connection refused",
		"1/4",
	)
	if m.running != 0 {
		t.Errorf("running = %d after every scan finished", m.running)
	}
}

func TestDetails(t *testing.T) {
	m := newTestModel(t, "ready.test", "capable.test", "notready.test", "old.test", "down.test")
	scanAll(t, m)

	// ready.test is selected first.
	wantView(t, m,
		"a modern client negotiates a post-quantum key exchange",
		"TLS 1.3 · TLS_AES_128_GCM_SHA256 · X25519MLKEM768 (hybrid)",
		"ML-KEM alone MLKEM1024",
		"no: X25519Kyber768Draft00",
		"CN=ready.test · ECDSA P-256 · signed with ECDSA-SHA256",
		"ECDSA P-384 (SHA256-RSA)",
	)

	press(m, "down") // capable.test
	wantView(t, m, "HelloRetryRequest (one extra round trip)", "x25519 (classical)")

	press(m, "down") // notready.test: one probe got no answer
	wantView(t, m, "MLKEM1024?", "MLKEM1024: i/o timeout")

	press(m, "down") // old.test: no group, nothing probed
	wantView(t, m, "TLS 1.2 at most", "not probed")

	press(m, "down") // down.test
	wantView(t, m, "the target could not be scanned", "connection refused")

	// enter hides the box and gives its rows to the table.
	before := m.table.Height()
	press(m, "enter")
	if strings.Contains(view(m), "Details") || m.table.Height() <= before {
		t.Errorf("details still shown, or the table didn't grow (%d -> %d)", before, m.table.Height())
	}
	press(m, "enter")
	wantView(t, m, "Details")
}

func TestConcurrencyLimit(t *testing.T) {
	o := Options{Scan: fakeScan, Concurrency: 2}
	for _, s := range []string{"a.test", "b.test", "c.test", "d.test", "e.test"} {
		o.Targets = append(o.Targets, target(t, s))
	}
	m := New(context.Background(), o)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})

	cmds := m.startScans()
	if len(cmds) != 2 || m.running != 2 {
		t.Fatalf("started %d scans, running = %d, want 2", len(cmds), m.running)
	}
	if more := m.startScans(); len(more) != 0 {
		t.Fatalf("started %d more scans past the limit", len(more))
	}
	// One finishes: exactly one more starts.
	_, next := m.Update(cmds[0]())
	if m.running != 2 {
		t.Errorf("running = %d after one finished and one started, want 2", m.running)
	}
	finish(t, m, cmds[1], next)
	if got := strings.Join(column(m, 1), " "); got != "error error error error error" || m.running != 0 {
		t.Errorf("verdicts = %q, running = %d", got, m.running)
	}
}

func TestAddTargets(t *testing.T) {
	m := newTestModel(t)
	// No targets: Init opens the prompt.
	if m.Init(); !m.adding {
		t.Fatal("the prompt is not open on an empty start")
	}
	wantView(t, m, "Add targets", "no targets yet")

	typeText(m, "http://nope.test")
	press(m, "enter")
	if !m.adding || len(m.entries) != 0 {
		t.Fatalf("a bad target was accepted: adding=%v entries=%d", m.adding, len(m.entries))
	}
	wantView(t, m, "only https URLs are supported")

	// Typing clears the error. One bad target rejects the whole line.
	typeText(m, "x")
	if m.inputErr != "" {
		t.Errorf("error still shown after typing: %q", m.inputErr)
	}
	m.input.SetValue("ready.test exa mple:0:1")
	press(m, "enter")
	if len(m.entries) != 0 {
		t.Fatalf("half of a bad line was added: %d entries", len(m.entries))
	}

	m.input.SetValue("ready.test, old.test:8443  ready.test")
	finish(t, m, press(m, "enter"))
	if m.adding {
		t.Error("the prompt stayed open")
	}
	if got := strings.Join(column(m, 0), " "); got != "ready.test:443 old.test:8443" {
		t.Errorf("targets = %q, want the duplicate dropped", got)
	}
	if got := strings.Join(column(m, 1), " "); got != "ready blocked" {
		t.Errorf("verdicts = %q", got)
	}
	// The cursor lands on the last target added.
	if e := m.selected(); e == nil || e.key() != "ready.test:443" {
		t.Errorf("selected = %+v, want the last one typed", e)
	}

	// esc closes the prompt without adding.
	press(m, "a")
	typeText(m, "capable.test")
	press(m, "esc")
	if m.adding || len(m.entries) != 2 {
		t.Errorf("esc: adding=%v entries=%d", m.adding, len(m.entries))
	}
	// Keys typed in the prompt are text, not commands: "q" must not quit.
	press(m, "a")
	if _, cmd := m.Update(key("q")); cmd != nil && isQuit(cmd) {
		t.Error("q quit while typing a target")
	}
}

func isQuit(cmd tea.Cmd) bool {
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

func TestRescanAndStaleResults(t *testing.T) {
	calls := map[string]int{}
	o := Options{Targets: []probe.Target{target(t, "ready.test"), target(t, "old.test")},
		Scan: func(ctx context.Context, pt probe.Target) probe.Result {
			calls[pt.Host]++
			return fakeScan(ctx, pt)
		}}
	m := New(context.Background(), o)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	scanAll(t, m)

	// r rescans the selected target only.
	finish(t, m, press(m, "r"))
	if calls["ready.test"] != 2 || calls["old.test"] != 1 {
		t.Errorf("after r: calls = %v", calls)
	}
	// R rescans all.
	finish(t, m, press(m, "R"))
	if calls["ready.test"] != 3 || calls["old.test"] != 2 {
		t.Errorf("after R: calls = %v", calls)
	}

	// r on a target that is already being scanned doesn't queue a second scan.
	cmd := press(m, "r")
	if again := press(m, "r"); again != nil {
		if _, ok := again().(tea.BatchMsg); ok {
			t.Error("a second scan was started for a target already being scanned")
		}
	}
	finish(t, m, cmd)
	if calls["ready.test"] != 4 {
		t.Errorf("calls = %v, want one scan for two presses", calls)
	}

	// A result from before a rescan is dropped, and still frees its slot.
	e := m.byKey["ready.test:443"]
	m.running = 1
	m.Update(scanDoneMsg{key: e.key(), gen: e.gen - 1, result: probe.Result{Verdict: probe.Failed, Error: "stale"}})
	if e.result.Verdict != probe.Ready || m.running != 0 {
		t.Errorf("stale result applied (%s) or slot not freed (running %d)", e.result.Verdict, m.running)
	}
	// Same for a target removed while it was being scanned.
	m.running = 1
	m.Update(scanDoneMsg{key: "gone.test:443", result: probe.Result{Verdict: probe.Ready}})
	if len(m.entries) != 2 || m.running != 0 {
		t.Errorf("a result for a removed target changed the list: %d entries, running %d", len(m.entries), m.running)
	}
}

func TestRemove(t *testing.T) {
	m := newTestModel(t, "ready.test", "old.test", "down.test")
	scanAll(t, m)
	press(m, "down", "x") // old.test
	if got := strings.Join(column(m, 0), " "); got != "ready.test:443 down.test:443" {
		t.Errorf("targets = %q", got)
	}
	// The cursor stays at the same position, now on the next target.
	if e := m.selected(); e == nil || e.key() != "down.test:443" {
		t.Errorf("selected = %+v", e)
	}
	press(m, "x", "x")
	if len(m.entries) != 0 || m.selected() != nil {
		t.Errorf("entries = %d after removing all", len(m.entries))
	}
	press(m, "x", "r") // nothing selected: no panic
	wantView(t, m, "no targets yet", "no target selected")

	// A removed target can be added again and is scanned again.
	press(m, "a")
	m.input.SetValue("old.test")
	finish(t, m, press(m, "enter"))
	if got := strings.Join(column(m, 1), " "); got != "blocked" {
		t.Errorf("verdicts = %q", got)
	}
}

func TestSort(t *testing.T) {
	m := newTestModel(t, "ready.test", "down.test", "capable.test", "old.test", "notready.test")
	scanAll(t, m)
	press(m, "down", "down") // capable.test

	press(m, "o") // verdict: worst first
	if got := strings.Join(column(m, 1), " "); got != "blocked not-ready capable error ready" {
		t.Errorf("by verdict = %q", got)
	}
	// The cursor follows its target through the reorder.
	if e := m.selected(); e == nil || e.key() != "capable.test:443" {
		t.Errorf("selected = %+v after sorting", e)
	}
	wantView(t, m, "sort: verdict")

	press(m, "o") // target
	if got := strings.Join(column(m, 0), " "); got != "capable.test:443 down.test:443 notready.test:443 old.test:443 ready.test:443" {
		t.Errorf("by target = %q", got)
	}
	press(m, "o") // back to the order added
	if got := column(m, 0)[0]; got != "ready.test:443" {
		t.Errorf("by added: first = %q", got)
	}

	// A target still being scanned sorts last by verdict.
	press(m, "a")
	m.input.SetValue("zzz.test")
	press(m, "enter") // queued, its scan not run
	press(m, "o")
	if got := column(m, 0); got[len(got)-1] != "zzz.test:443" {
		t.Errorf("pending target not last: %v", got)
	}
}

func TestFilter(t *testing.T) {
	m := newTestModel(t, "ready.test", "capable.test", "old.test", "down.test")
	scanAll(t, m)

	press(m, "/")
	typeText(m, "MLKEM")
	if got := strings.Join(column(m, 0), " "); got != "ready.test:443 capable.test:443" {
		t.Errorf("filter by group = %q", got)
	}
	wantView(t, m, "2 shown")
	// q is text while filtering.
	if _, cmd := m.Update(key("q")); cmd != nil && isQuit(cmd) {
		t.Error("q quit while typing a filter")
	}
	press(m, "enter") // keeps the filter, returns the keys to the table
	if m.filtering || m.filter.Value() != "MLKEMq" {
		t.Errorf("filtering=%v value=%q", m.filtering, m.filter.Value())
	}
	wantView(t, m, "no target matches the filter")

	press(m, "esc") // clears it
	if len(m.rows) != 4 {
		t.Errorf("rows = %d after clearing the filter", len(m.rows))
	}

	for needle, want := range map[string]string{
		"blocked":    "old.test:443",
		"refused":    "down.test:443",
		"capable.te": "capable.test:443",
		"TLS 1.2":    "old.test:443",
	} {
		press(m, "/")
		typeText(m, needle)
		if got := strings.Join(column(m, 0), " "); got != want {
			t.Errorf("filter %q = %q, want %q", needle, got, want)
		}
		press(m, "esc")
	}
}

func TestQuitCancelsScans(t *testing.T) {
	m := newTestModel(t, "ready.test")
	for _, k := range []string{"q"} {
		_, cmd := m.Update(key(k))
		if cmd == nil || !isQuit(cmd) {
			t.Fatalf("%s did not quit", k)
		}
	}
	if m.ctx.Err() == nil {
		t.Error("the scan context was not cancelled on quit")
	}
	// ctrl+c quits from the prompt and the filter too.
	for _, open := range []string{"a", "/"} {
		m := newTestModel(t, "ready.test")
		press(m, open)
		_, cmd := m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
		if cmd == nil || !isQuit(cmd) {
			t.Errorf("ctrl+c did not quit after %q", open)
		}
	}
}

// Every size must render without a panic, and no line may be wider than the
// terminal: a longer line wraps and breaks the whole layout.
func TestRenderFitsEverySize(t *testing.T) {
	m := newTestModel(t, "ready.test", "capable.test:8443", "notready.test", "old.test", "down.test",
		"a-very-long-host-name-that-does-not-fit.in-a-narrow-terminal.example.test:8443")
	scanAll(t, m)
	for _, open := range []string{"", "a", "/"} {
		if open != "" {
			press(m, open)
		}
		for w := 10; w <= 200; w += 7 {
			for _, h := range []int{5, 12, 15, 19, 24, 50} {
				m.Update(tea.WindowSizeMsg{Width: w, Height: h})
				lines := strings.Split(m.render(), "\n")
				// From 15 rows up (chrome, the smallest table and the prompt)
				// nothing may be pushed off screen.
				if h >= 15 && len(lines) > h {
					t.Fatalf("%dx%d (open %q): %d lines", w, h, open, len(lines))
				}
				for i, line := range lines {
					if got := ansi.StringWidth(line); got > max(w, 26) {
						t.Fatalf("%dx%d (open %q): line %d is %d wide: %q", w, h, open, i, got, ansi.Strip(line))
					}
				}
			}
		}
		press(m, "esc")
	}
}

func TestFitColumns(t *testing.T) {
	specs := (&Model{rows: nil}).columnSpecs()
	titles := func(width int) string {
		cols, keep := fitColumns(specs, width)
		if len(cols) != len(keep) {
			t.Fatalf("width %d: %d columns for %d kept specs", width, len(cols), len(keep))
		}
		total := 0
		var names []string
		for _, c := range cols {
			total += c.Width + 2
			names = append(names, c.Title)
		}
		if total > width && len(cols) > 2 {
			t.Errorf("width %d: columns take %d", width, total)
		}
		return strings.Join(names, ",")
	}
	if got := titles(140); got != "TARGET,VERDICT,TLS,NEGOTIATED,PQ GROUPS SUPPORTED,TOOK" {
		t.Errorf("wide = %s", got)
	}
	// Narrower: TOOK goes first, then TLS, then NEGOTIATED.
	for _, tt := range []struct {
		width int
		want  string
	}{
		// Fixed widths plus 2 of padding per column, plus 20 for the flex column.
		{77, "TARGET,VERDICT,TLS,NEGOTIATED,PQ GROUPS SUPPORTED,TOOK"},
		{76, "TARGET,VERDICT,TLS,NEGOTIATED,PQ GROUPS SUPPORTED"},
		{68, "TARGET,VERDICT,NEGOTIATED,PQ GROUPS SUPPORTED"},
		{63, "TARGET,VERDICT,PQ GROUPS SUPPORTED"},
		{30, "TARGET,VERDICT,PQ GROUPS SUPPORTED"},
	} {
		if got := titles(tt.width); got != tt.want {
			t.Errorf("width %d = %s, want %s", tt.width, got, tt.want)
		}
	}
}

func TestScanTimingShown(t *testing.T) {
	m := newTestModel(t, "ready.test")
	e := m.entries[0]
	m.running = 1
	e.state = scanning
	m.Update(scanDoneMsg{key: e.key(), gen: e.gen, result: fakeScan(context.Background(), e.target), took: 1234 * time.Millisecond})
	if got := column(m, 5)[0]; got != "1.23s" {
		t.Errorf("took = %q", got)
	}
}
