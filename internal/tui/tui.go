// Package tui is an interactive front end for pqq: a table of TLS listeners with
// their post-quantum verdict, filled in as the scans finish, and the detail of
// the selected one.
package tui

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/table"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/jfagoagas/pqq/internal/probe"
)

// ScanFunc scans one target. main wires it to probe.Scan; tests use fakes.
type ScanFunc func(ctx context.Context, t probe.Target) probe.Result

type Options struct {
	Targets []probe.Target // scanned on start; none opens the add prompt
	Scan    ScanFunc
	// Concurrency is how many targets are scanned at once. Zero means 8.
	Concurrency int
}

// state is where a target is in its scan.
type state int

const (
	queued state = iota
	scanning
	done
)

// entry is one target and its latest result.
type entry struct {
	target probe.Target
	seq    int // order it was added in
	state  state
	// gen counts scans of this target. A result from an earlier gen is dropped:
	// the target was rescanned, or removed and added again, meanwhile.
	gen    int
	result probe.Result
	took   time.Duration
}

func (e *entry) key() string { return e.target.String() }

type scanDoneMsg struct {
	key    string
	gen    int
	result probe.Result
	took   time.Duration
}

type sortMode int

const (
	sortAdded sortMode = iota
	sortVerdict
	sortTarget
	numSorts
)

func (s sortMode) String() string {
	switch s {
	case sortVerdict:
		return "verdict"
	case sortTarget:
		return "target"
	}
	return "added"
}

// verdictRank orders verdicts worst first, for the verdict sort. Targets still
// being scanned go last.
func verdictRank(e *entry) int {
	if e.state != done {
		return 99
	}
	switch e.result.Verdict {
	case probe.Blocked:
		return 0
	case probe.NotReady:
		return 1
	case probe.Inconclusive:
		return 2
	case probe.Capable:
		return 3
	case probe.Failed:
		return 4
	case probe.Ready:
		return 5
	}
	return 98
}

type Model struct {
	ctx    context.Context
	cancel context.CancelFunc
	opts   Options
	now    func() time.Time

	entries []*entry // in the order added
	byKey   map[string]*entry
	nextSeq int
	running int // scans in flight; never above opts.Concurrency

	width, height int
	mainBoxHeight int

	table   table.Model
	rows    []table.Row // every column, before fitColumns drops some
	rowKeys []string    // entry key per row, to keep the cursor on its target
	keep    []int

	filter    textinput.Model
	filtering bool

	input    textinput.Model // the "add targets" prompt
	adding   bool
	inputErr string

	spinner spinner.Model
	sort    sortMode
	detail  bool // the user wants the details box
	// detailShown is detail, unless the terminal is too short for it. layout sets it.
	detailShown bool
}

func New(ctx context.Context, o Options) *Model {
	t := table.New(table.WithFocused(true))
	st := table.DefaultStyles()
	st.Header = st.Header.BorderStyle(lipgloss.NormalBorder()).BorderBottom(true).BorderForeground(colorDim).Bold(true)
	st.Selected = st.Selected.Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Bold(false)
	t.SetStyles(st)

	f := textinput.New()
	f.Prompt = "/ "
	f.Placeholder = "filter by target, verdict or group"

	in := textinput.New()
	in.Prompt = "targets: "
	in.Placeholder = "example.org api.example.org:8443"

	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	ctx, cancel := context.WithCancel(ctx)
	m := &Model{
		ctx: ctx, cancel: cancel, opts: o, now: time.Now,
		byKey:   map[string]*entry{},
		table:   t,
		filter:  f,
		input:   in,
		spinner: spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(lipgloss.NewStyle().Foreground(colorAccent))),
		detail:  true,
	}
	for _, target := range o.Targets {
		m.add(target)
	}
	return m
}

func (m *Model) Init() tea.Cmd {
	cmds := append([]tea.Cmd{m.spinner.Tick}, m.startScans()...)
	if len(m.entries) == 0 {
		cmds = append(cmds, m.openPrompt())
	}
	return tea.Batch(cmds...)
}

// add queues a target. It reports false for one that is already listed.
func (m *Model) add(t probe.Target) bool {
	if _, ok := m.byKey[t.String()]; ok {
		return false
	}
	e := &entry{target: t, seq: m.nextSeq}
	m.nextSeq++
	m.entries = append(m.entries, e)
	m.byKey[e.key()] = e
	return true
}

// startScans starts queued targets, oldest first, up to the concurrency limit.
func (m *Model) startScans() []tea.Cmd {
	var cmds []tea.Cmd
	for _, e := range m.entries {
		if m.running >= m.opts.Concurrency {
			break
		}
		if e.state != queued {
			continue
		}
		e.state = scanning
		m.running++
		key, gen, target := e.key(), e.gen, e.target
		cmds = append(cmds, func() tea.Msg {
			start := time.Now()
			res := m.opts.Scan(m.ctx, target)
			return scanDoneMsg{key: key, gen: gen, result: res, took: time.Since(start)}
		})
	}
	return cmds
}

// rescan queues a finished target again. A target that is queued or being
// scanned is left alone: its result is already on the way.
func (m *Model) rescan(e *entry) {
	if e.state == done {
		e.state = queued
		e.gen++
	}
}

func (m *Model) remove(key string) {
	delete(m.byKey, key)
	m.entries = slices.DeleteFunc(m.entries, func(e *entry) bool { return e.key() == key })
}

// selected is the entry under the cursor, or nil when the table is empty.
func (m *Model) selected() *entry {
	cur := m.table.Cursor()
	if cur < 0 || cur >= len(m.rowKeys) {
		return nil
	}
	return m.byKey[m.rowKeys[cur]]
}

func (m *Model) openPrompt() tea.Cmd {
	m.adding = true
	m.inputErr = ""
	m.input.SetValue("")
	m.layout()
	return m.input.Focus()
}

func (m *Model) closePrompt() {
	m.adding = false
	m.input.Blur()
	m.layout()
}

// submitPrompt adds every target typed in the prompt, separated by spaces or
// commas. One bad target rejects the line, so nothing is half-added.
func (m *Model) submitPrompt() tea.Cmd {
	fields := strings.FieldsFunc(m.input.Value(), func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
	if len(fields) == 0 {
		m.inputErr = "type a host, host:port or https URL"
		return nil
	}
	targets := make([]probe.Target, len(fields))
	for i, f := range fields {
		t, err := probe.ParseTarget(f)
		if err != nil {
			m.inputErr = err.Error()
			return nil
		}
		targets[i] = t
	}
	last := ""
	for _, t := range targets {
		m.add(t)
		last = t.String()
	}
	m.closePrompt()
	m.moveCursorTo(last)
	return tea.Batch(m.startScans()...)
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.layout()
		return m, nil

	case tea.KeyPressMsg: // KeyMsg also matches releases
		return m.handleKey(msg)

	case scanDoneMsg:
		m.running-- // the slot is free even when the result is stale
		if e := m.byKey[msg.key]; e != nil && e.gen == msg.gen {
			e.state, e.result, e.took = done, msg.result, msg.took
		}
		m.refresh()
		return m, tea.Batch(m.startScans()...)

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	}
	// What's left belongs to the focused input: its cursor blink and pastes.
	var cmd tea.Cmd
	switch {
	case m.adding:
		m.input, cmd = m.input.Update(msg)
	case m.filtering:
		m.filter, cmd = m.filter.Update(msg)
		m.refresh()
	}
	return m, cmd
}

func (m *Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.adding {
		switch msg.String() {
		case "ctrl+c":
			return m.quit()
		case "esc":
			m.closePrompt()
			return m, nil
		case "enter":
			return m, m.submitPrompt()
		}
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		m.inputErr = ""
		return m, cmd
	}

	if m.filtering {
		switch msg.String() {
		case "ctrl+c":
			return m.quit()
		case "esc":
			m.filter.SetValue("")
			fallthrough
		case "enter":
			m.filtering = false
			m.filter.Blur()
			m.layout()
			return m, nil
		}
		var cmd tea.Cmd
		m.filter, cmd = m.filter.Update(msg)
		m.refresh()
		return m, cmd
	}

	switch msg.String() {
	case "q", "ctrl+c":
		return m.quit()
	case "a":
		return m, m.openPrompt()
	case "/":
		m.filtering = true
		m.layout()
		return m, m.filter.Focus()
	case "esc":
		if m.filter.Value() != "" {
			m.filter.SetValue("")
			m.layout()
		}
	case "enter":
		m.detail = !m.detail
		m.layout()
	case "o":
		key := ""
		if e := m.selected(); e != nil {
			key = e.key()
		}
		m.sort = (m.sort + 1) % numSorts
		m.refresh()
		m.moveCursorTo(key)
	case "r":
		if e := m.selected(); e != nil {
			m.rescan(e)
			m.refresh()
			return m, tea.Batch(m.startScans()...)
		}
	case "R":
		for _, e := range m.entries {
			m.rescan(e)
		}
		m.refresh()
		return m, tea.Batch(m.startScans()...)
	case "x":
		if e := m.selected(); e != nil {
			m.remove(e.key())
			m.refresh()
		}
	default:
		before := m.table.Cursor()
		var cmd tea.Cmd
		m.table, cmd = m.table.Update(msg)
		if m.table.Cursor() != before {
			m.applyRows()
		}
		return m, cmd
	}
	return m, nil
}

func (m *Model) quit() (tea.Model, tea.Cmd) {
	m.cancel() // scans in flight stop at their next read
	return m, tea.Quit
}

// ordered returns the entries in the current sort order.
func (m *Model) ordered() []*entry {
	out := slices.Clone(m.entries)
	switch m.sort {
	case sortVerdict:
		slices.SortStableFunc(out, func(a, b *entry) int {
			return cmp.Or(cmp.Compare(verdictRank(a), verdictRank(b)), cmp.Compare(a.seq, b.seq))
		})
	case sortTarget:
		slices.SortStableFunc(out, func(a, b *entry) int { return cmp.Compare(a.key(), b.key()) })
	case sortAdded, numSorts:
	}
	return out
}

// searchText is what the filter matches for one entry.
func searchText(e *entry) string {
	parts := []string{e.key()}
	switch e.state {
	case queued:
		parts = append(parts, "queued")
	case scanning:
		parts = append(parts, "scanning")
	case done:
		parts = append(parts, string(e.result.Verdict), e.result.Error)
		if hs := e.result.Handshake; hs != nil {
			parts = append(parts, hs.VersionName, groupName(hs.Group))
		}
		for _, g := range e.result.SupportedPQ() {
			parts = append(parts, g.Name)
		}
	}
	return strings.ToLower(strings.Join(parts, " "))
}

// refresh rebuilds the rows from the entries, keeping the cursor on its target.
func (m *Model) refresh() {
	prevKey := ""
	if cur := m.table.Cursor(); cur >= 0 && cur < len(m.rowKeys) {
		prevKey = m.rowKeys[cur]
	}
	prevCur := m.table.Cursor()

	needle := strings.ToLower(strings.TrimSpace(m.filter.Value()))
	m.rows, m.rowKeys = m.rows[:0], m.rowKeys[:0]
	for _, e := range m.ordered() {
		if needle != "" && !strings.Contains(searchText(e), needle) {
			continue
		}
		m.rowKeys = append(m.rowKeys, e.key())
		m.rows = append(m.rows, m.row(e))
	}

	cols, keep := fitColumns(m.columnSpecs(), m.innerWidth())
	m.keep = keep
	// Columns and rows can disagree for a moment; clear the rows first so the
	// table never renders a row wider than its columns.
	m.table.SetRows(nil)
	m.table.SetColumns(cols)
	m.applyRows()

	// Same target if it is still listed, else the same position.
	cur := min(max(prevCur, 0), max(len(m.rows)-1, 0))
	if i := slices.Index(m.rowKeys, prevKey); prevKey != "" && i >= 0 {
		cur = i
	}
	if len(m.rows) > 0 {
		m.table.SetCursor(cur)
		m.applyRows()
	}
}

func (m *Model) moveCursorTo(key string) {
	if i := slices.Index(m.rowKeys, key); i >= 0 {
		m.table.SetCursor(i)
		m.applyRows()
	}
}

// row is one table row with every column.
func (m *Model) row(e *entry) table.Row {
	switch e.state {
	case queued:
		return table.Row{e.key(), styleDim.Render("queued"), "", "", "", ""}
	case scanning:
		return table.Row{e.key(), styleDim.Render("scanning…"), "", "", "", ""}
	case done:
	}
	r := e.result
	took := e.took.Round(10 * time.Millisecond).String()
	if r.Handshake == nil {
		return table.Row{e.key(), styleVerdict(r.Verdict), "-", "-", styleDim.Render(r.Error), took}
	}
	pq := "-"
	if groups := r.SupportedPQ(); len(groups) > 0 {
		names := make([]string, len(groups))
		for i, g := range groups {
			names[i] = g.Name
		}
		pq = strings.Join(names, ", ")
	}
	return table.Row{e.key(), styleVerdict(r.Verdict), strings.TrimPrefix(r.Handshake.VersionName, "TLS "), groupName(r.Handshake.Group), pq, took}
}

// applyRows projects the rows onto the kept columns. The selected row loses its
// colors: the table draws it on its own background, and a styled cell would
// reset that background halfway through the line.
func (m *Model) applyRows() {
	rows := make([]table.Row, len(m.rows))
	for i, r := range m.rows {
		p := make(table.Row, len(m.keep))
		for j, k := range m.keep {
			p[j] = r[k]
		}
		rows[i] = p
	}
	m.table.SetRows(rows) // clamps the cursor to the new length
	if m.table.Cursor() < 0 && len(rows) > 0 {
		m.table.SetCursor(0) // SetRows leaves the cursor at -1 after an empty table
	}
	if cur := m.table.Cursor(); cur >= 0 && cur < len(rows) {
		for j, cell := range rows[cur] {
			rows[cur][j] = ansi.Strip(cell)
		}
		m.table.SetRows(rows)
	}
}

// colSpec describes one column. Exactly one column per table is flex: it takes
// whatever width is left. When that falls under minFlex, columns are dropped
// (highest drop first), then shrink columns give up width.
type colSpec struct {
	title  string
	width  int
	flex   bool
	drop   int  // 0 = always shown; higher = dropped earlier on narrow terminals
	shrink bool // may be narrowed (and truncated) as a last resort
}

const (
	minFlex      = 20 // narrowest useful flex column
	minShrinkCol = 12
	// minMainBoxHeight is borders, header, its rule and three rows.
	minMainBoxHeight = 7
)

func (m *Model) columnSpecs() []colSpec {
	// TARGET is sized to its content. Stretching it to the full width puts the
	// verdict a screen away from the target it describes.
	longest := len("TARGET")
	for _, r := range m.rows {
		longest = max(longest, len(r[0]))
	}
	return []colSpec{
		{title: "TARGET", width: longest, shrink: true}, {title: "VERDICT", width: 12},
		{title: "TLS", width: 3, drop: 2}, {title: "NEGOTIATED", width: 18, drop: 1},
		{title: "PQ GROUPS SUPPORTED", flex: true}, {title: "TOOK", width: 6, drop: 3},
	}
}

// fitColumns picks the columns that fit in width and sizes them. keep holds the
// indexes of the kept specs, so rows (built with every column) can be projected.
// Each cell has 1 column of padding on each side.
func fitColumns(specs []colSpec, width int) (cols []table.Column, keep []int) {
	specs = slices.Clone(specs)
	for i := range specs {
		keep = append(keep, i)
	}
	spare := func() int {
		used := 2 * len(keep)
		for _, k := range keep {
			if !specs[k].flex {
				used += specs[k].width
			}
		}
		return width - used
	}

	for spare() < minFlex {
		victim := -1
		for i, k := range keep {
			if specs[k].drop > 0 && (victim < 0 || specs[k].drop > specs[keep[victim]].drop) {
				victim = i
			}
		}
		if victim < 0 {
			break
		}
		keep = slices.Delete(keep, victim, victim+1)
	}
	// Still too wide: narrow the shrink columns, truncating their content.
	for _, k := range keep {
		if short := minFlex - spare(); short > 0 && specs[k].shrink {
			// Never wider than it was: a short column is already under the floor.
			specs[k].width = max(specs[k].width-short, min(minShrinkCol, specs[k].width))
		}
	}

	for _, k := range keep {
		w := specs[k].width
		if specs[k].flex {
			w = max(spare(), 1)
		}
		cols = append(cols, table.Column{Title: specs[k].title, Width: w})
	}
	return cols, keep
}

func (m *Model) layout() {
	if m.width == 0 {
		return
	}
	// Everything not taken by chrome and the optional boxes goes to the main box.
	main := m.height - chromeRows
	if m.adding {
		main -= promptBoxHeight
	}
	// The details box is the first thing to go on a short terminal: with it,
	// the prompt and the table would push the status and help lines off screen.
	m.detailShown = m.detail && main-detailBoxHeight >= minMainBoxHeight
	if m.detailShown {
		main -= detailBoxHeight
	}
	m.mainBoxHeight = max(main, minMainBoxHeight)

	body := m.mainBoxHeight - 2 // borders
	if m.filterShown() {
		body-- // the filter line sits at the bottom of the main box
	}
	iw := m.innerWidth()
	m.filter.SetWidth(iw - 4)
	// textinput pads to its full width. Keep it short so a validation error
	// fits beside it; longer input scrolls horizontally.
	m.input.SetWidth(max(min(iw-50, 50), 10))
	m.table.SetWidth(iw)
	m.table.SetHeight(max(body, 4))
	m.refresh()
}

func (m *Model) filterShown() bool { return m.filtering || m.filter.Value() != "" }

func groupName(g probe.Group) string {
	switch {
	case g.Name != "":
		return g.Name
	case g.ID == 0:
		return "-" // no (EC)DHE key exchange
	}
	return fmt.Sprintf("0x%04X", g.ID)
}
