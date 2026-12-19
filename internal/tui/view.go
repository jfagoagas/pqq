package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/jfagoagas/pqq/internal/probe"
)

var (
	colorAccent = lipgloss.Color("69")
	colorDim    = lipgloss.Color("241")
	colorWarn   = lipgloss.Color("214")
	colorErr    = lipgloss.Color("203")
	colorOK     = lipgloss.Color("42")

	styleTitle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(colorAccent).Padding(0, 1)
	styleDim   = lipgloss.NewStyle().Foreground(colorDim)
	styleWarn  = lipgloss.NewStyle().Foreground(colorWarn)
	styleErr   = lipgloss.NewStyle().Foreground(colorErr)
	styleOK    = lipgloss.NewStyle().Foreground(colorOK)
	styleLabel = lipgloss.NewStyle().Foreground(colorDim).Width(13)
	styleEmpty = lipgloss.NewStyle().Foreground(colorDim).Padding(1, 2)
)

func verdictStyle(v probe.Verdict) lipgloss.Style {
	switch v {
	case probe.Ready:
		return styleOK
	case probe.Capable, probe.Inconclusive:
		return styleWarn
	case probe.NotReady, probe.Blocked, probe.Failed:
		return styleErr
	}
	return lipgloss.NewStyle()
}

func styleVerdict(v probe.Verdict) string { return verdictStyle(v).Render(string(v)) }

// verdictMeaning is one line for the details box.
func verdictMeaning(v probe.Verdict) string {
	switch v {
	case probe.Ready:
		return "a modern client negotiates a post-quantum key exchange"
	case probe.Capable:
		return "supports a post-quantum group, but a modern client gets a classical one"
	case probe.NotReady:
		return "TLS 1.3 without any post-quantum group"
	case probe.Blocked:
		return "TLS 1.2 at most: post-quantum key exchange needs TLS 1.3"
	case probe.Inconclusive:
		return "classical group negotiated, and some probes got no clear answer"
	case probe.Failed:
		return "the target could not be scanned"
	}
	return ""
}

// View declares the alt screen itself. In Bubble Tea v2 that's a property of the
// view, not a program option. The mouse is left to the terminal, so text can be
// selected and copied the usual way.
func (m *Model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	return v
}

func (m *Model) render() string {
	if m.width == 0 {
		return "starting…"
	}
	w := m.boxWidth()
	parts := []string{"", m.headerView(), ""}
	// Whichever input has focus gets the accent border; the main box dims meanwhile.
	parts = append(parts, box(boxTitle("Targets", colorAccent), m.tableRight(), m.mainBody(), w, m.mainBoxHeight, !m.adding))
	if m.detailShown {
		parts = append(parts, box(boxTitle("Details", colorDim), "", strings.Join(m.detailLines(), "\n"), w, detailBoxHeight, false))
	}
	if m.adding {
		line := m.input.View()
		if m.inputErr != "" {
			line += styleErr.Render("  " + m.inputErr)
		}
		parts = append(parts, box(boxTitle("Add targets", colorAccent), "", line, w, promptBoxHeight, true))
	}
	parts = append(parts, m.statusView(), m.helpView())

	// Indent every line by the margin: boxes, header and status alike.
	margin := strings.Repeat(" ", marginX)
	lines := strings.Split(lipgloss.JoinVertical(lipgloss.Left, parts...), "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = margin + l
		}
	}
	return strings.Join(lines, "\n")
}

// mainBody is the table (or an empty-state message) plus the filter line when active.
func (m *Model) mainBody() string {
	body := m.table.View()
	if len(m.rows) == 0 {
		// An empty table can't tell "nothing added" from "filtered out".
		msg := "no targets yet: press a to add one"
		if len(m.entries) > 0 {
			msg = "no target matches the filter: esc clears it"
		}
		body = lipgloss.NewStyle().Height(m.table.Height() + 2).Render(styleEmpty.Render(msg))
	}
	if m.filterShown() {
		body += "\n" + m.filter.View()
	}
	return body
}

// counts is how many targets have each verdict, and how many are not done yet.
func (m *Model) counts() (byVerdict map[probe.Verdict]int, pending int) {
	byVerdict = map[probe.Verdict]int{}
	for _, e := range m.entries {
		if e.state != done {
			pending++
			continue
		}
		byVerdict[e.result.Verdict]++
	}
	return byVerdict, pending
}

func (m *Model) headerView() string {
	left := styleTitle.Render("pqq") + " " + styleDim.Render("post-quantum readiness of TLS listeners")
	byVerdict, _ := m.counts()
	var right []string
	for _, v := range []probe.Verdict{probe.Ready, probe.Capable, probe.NotReady, probe.Blocked, probe.Inconclusive, probe.Failed} {
		if n := byVerdict[v]; n > 0 {
			right = append(right, verdictStyle(v).Render(fmt.Sprintf("%d %s", n, v)))
		}
	}
	return spread(m.boxWidth(), left, strings.Join(right, styleDim.Render(" · ")))
}

// tableRight is the main box's top-right corner: sort order and row position.
func (m *Model) tableRight() string {
	right := []string{styleDim.Render("sort: ") + m.sort.String()}
	if n := len(m.rows); n > 0 {
		right = append(right, styleDim.Render(fmt.Sprintf("%d/%d", m.table.Cursor()+1, n)))
	}
	return strings.Join(right, styleDim.Render(" · "))
}

// lineWidth is the width of the lines below the boxes. They're inset like box
// content so their text lines up with the table's first column.
func (m *Model) lineWidth() int { return m.boxWidth() - 2*boxPad }

func inset(s string) string { return strings.Repeat(" ", boxPad) + s }

func (m *Model) statusView() string {
	_, pending := m.counts()
	total := len(m.entries)
	var left string
	switch {
	case total == 0:
		left = styleDim.Render("type a host and press enter")
	case pending > 0:
		left = m.spinner.View() + fmt.Sprintf(" scanning: %d of %s done", total-pending, plural(total, "target"))
	default:
		left = plural(total, "target") + " scanned"
	}
	if shown := len(m.rows); m.filter.Value() != "" && shown != total {
		left += styleDim.Render(fmt.Sprintf(" · %d shown", shown))
	}
	return inset(truncate(left, m.lineWidth()))
}

func (m *Model) helpView() string {
	keys := "a add · r rescan · R rescan all · x remove · / filter · o sort · enter details · q quit"
	switch {
	case m.adding:
		keys = "enter add · esc cancel · ctrl+c quit"
	case m.filtering:
		keys = "enter keep filter · esc clear · ctrl+c quit"
	}
	return inset(styleDim.Render(truncate(keys, m.lineWidth())))
}

func label(name, value string) string { return styleLabel.Render(name) + value }

// detailLines is the details box content for the selected target. The box pads
// and truncates it, so a line may be longer than the box.
func (m *Model) detailLines() []string {
	e := m.selected()
	if e == nil {
		return []string{styleDim.Render("no target selected")}
	}
	lines := []string{label("target", e.key())}
	switch e.state {
	case queued:
		return append(lines, label("verdict", styleDim.Render("queued")))
	case scanning:
		return append(lines, label("verdict", styleDim.Render("scanning…")))
	case done:
	}
	r := e.result
	lines = append(lines, label("verdict", styleVerdict(r.Verdict)+styleDim.Render("  "+verdictMeaning(r.Verdict))))
	if r.Handshake == nil {
		return append(lines, label("error", styleErr.Render(r.Error)))
	}

	hs := r.Handshake
	negotiated := groupName(hs.Group)
	if hs.Group.Kind != "" {
		negotiated += styleDim.Render(" (" + string(hs.Group.Kind) + ")")
	}
	if hs.Group.PostQuantum() {
		negotiated = styleOK.Render(groupName(hs.Group)) + styleDim.Render(" ("+string(hs.Group.Kind)+")")
	}
	handshake := []string{hs.VersionName, hs.CipherSuite, negotiated}
	if hs.HelloRetryRequest {
		handshake = append(handshake, styleWarn.Render("HelloRetryRequest (one extra round trip)"))
	}
	lines = append(lines, label("handshake", strings.Join(handshake, styleDim.Render(" · "))))

	if len(r.Groups) == 0 {
		lines = append(lines, label("groups", styleDim.Render("not probed: the probes are TLS 1.3 ClientHellos")))
	} else {
		for _, k := range []struct {
			kind probe.Kind
			name string
		}{{probe.Hybrid, "hybrid"}, {probe.PurePQ, "ML-KEM alone"}, {probe.Obsolete, "obsolete"}, {probe.Classical, "classical"}} {
			lines = append(lines, label(k.name, groupLine(r.Groups, k.kind)))
		}
	}

	if len(hs.Certificates) > 0 {
		leaf := hs.Certificates[0]
		lines = append(lines, label("certificate", strings.Join([]string{leaf.Subject, leaf.PublicKey, "signed with " + leaf.SignatureAlgorithm}, styleDim.Render(" · "))))
		if rest := hs.Certificates[1:]; len(rest) > 0 {
			chain := make([]string, len(rest))
			for i, c := range rest {
				chain[i] = c.PublicKey + styleDim.Render(" ("+c.SignatureAlgorithm+")")
			}
			lines = append(lines, label("chain", strings.Join(chain, styleDim.Render(" ← "))))
		}
	}
	// Why a probe was unknown is the one thing the groups lines can't show.
	for _, g := range r.Groups {
		if g.Support == probe.Unknown {
			lines = append(lines, label("unknown", styleWarn.Render(g.Group.Name+": "+g.Detail)))
			break
		}
	}
	return lines
}

// groupLine lists the groups of one kind: supported ones first, then the ones
// with no clear answer, then the unsupported ones dimmed.
func groupLine(groups []probe.GroupResult, kind probe.Kind) string {
	var yes, unknown, no []string
	for _, g := range groups {
		if g.Group.Kind != kind {
			continue
		}
		switch g.Support {
		case probe.Supported:
			yes = append(yes, g.Group.Name)
		case probe.Unknown:
			unknown = append(unknown, g.Group.Name+"?")
		case probe.Unsupported:
			no = append(no, g.Group.Name)
		}
	}
	var parts []string
	if len(yes) > 0 {
		st := styleOK
		if kind == probe.Classical || kind == probe.Obsolete {
			st = lipgloss.NewStyle() // supported, but nothing to be glad about
		}
		parts = append(parts, st.Render(strings.Join(yes, ", ")))
	}
	if len(unknown) > 0 {
		parts = append(parts, styleWarn.Render(strings.Join(unknown, ", ")))
	}
	if len(no) > 0 {
		parts = append(parts, styleDim.Render("no: "+strings.Join(no, ", ")))
	}
	if len(parts) == 0 {
		return styleDim.Render("-")
	}
	return strings.Join(parts, styleDim.Render(" · "))
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// spread puts left and right on one line, right-aligned. When both don't fit,
// right is dropped and left is cut to the width.
func spread(width int, left, right string) string {
	gap := width - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 1 {
		return truncate(left, width)
	}
	return left + strings.Repeat(" ", gap) + right
}

// truncate cuts to width cells without splitting ANSI escape sequences, so styled
// text can be shortened safely.
func truncate(s string, width int) string {
	return ansi.Truncate(s, max(width, 1), "…")
}
