// Command pqq checks whether TLS listeners are ready for post-quantum cryptography.
//
//	pqq scan [flags] <target>...   check HTTPS listeners; "-" reads targets from stdin
//	pqq version                    print the version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/jfagoagas/pqq/internal/probe"
)

const usage = `pqq: check post-quantum readiness of TLS listeners

Usage:
  pqq scan [flags] <target>...   check HTTPS listeners; "-" reads targets from stdin
  pqq version                    print the version

A target is a host, host:port, [ipv6]:port or an https URL. The port defaults to 443.

Run "pqq scan -h" for flags.
`

const scanUsage = `Usage: pqq scan [flags] <target>...

Checks each target and prints one line per target, in the order given.

Verdicts:
  ready          a modern client negotiates a post-quantum key exchange
  capable        the server supports one, but a modern client gets a classical group
  not-ready      TLS 1.3 without any post-quantum group
  blocked        TLS 1.2 at most: post-quantum key exchange needs TLS 1.3
  inconclusive   classical group negotiated, and some probes got no clear answer
  error          the target could not be scanned

Exit status: 0 when every target was scanned, 1 when a target had an error,
2 for a bad command line, 130 when interrupted.

Flags:
`

// Test seams: tests point these at fakes instead of the network.
var (
	scanTarget = probe.Scan
	stdin      = io.Reader(os.Stdin)
)

var outputs = []string{"table", "json"}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// usageError is a bad command line: a flag, flag value or target. run exits 2 on it.
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func usageErrorf(format string, a ...any) error {
	return usageError{fmt.Errorf(format, a...)}
}

// errTargetsFailed makes run exit 1 after the results were printed.
var errTargetsFailed = errors.New("some targets could not be scanned")

// run executes one pqq command and returns the process exit code: 0 on success
// (and for -h), 1 when the command fails, 2 for a bad command line, and 130
// when Ctrl-C interrupts a scan, so `pqq scan x > f && next` stops there.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "scan":
		err = runScan(ctx, args[1:], stdout)
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, versionString())
		return 0
	default:
		fmt.Fprintf(stderr, "pqq: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	var ue usageError
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "pqq: %v\n", err)
		return 2
	case ctx.Err() != nil:
		// Interrupted: the output is partial.
		return 130
	case errors.Is(err, errTargetsFailed):
		return 1 // each failure is already in the output
	case err != nil:
		fmt.Fprintf(stderr, "pqq: %v\n", err)
		return 1
	}
	return 0
}

func runScan(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // errors and usage are printed here, once
	output := fs.String("o", "table", "output format: "+strings.Join(outputs, ", "))
	timeout := fs.Duration("timeout", 10*time.Second, "time limit for each connection")
	concurrency := fs.Int("c", 8, "targets scanned at the same time")
	fs.Usage = func() {} // flag calls it on every parse error; -h is handled below
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, scanUsage)
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return err
		}
		return usageError{err}
	}
	switch {
	case !slices.Contains(outputs, *output):
		return usageErrorf("-o %q: want one of %s", *output, strings.Join(outputs, ", "))
	case *timeout <= 0:
		return usageErrorf("-timeout must be positive")
	case *concurrency < 1:
		return usageErrorf("-c must be at least 1")
	}

	targets, err := readTargets(fs.Args())
	if err != nil {
		return err
	}

	results := scanAll(ctx, targets, probe.Options{Timeout: *timeout}, *concurrency)

	var write func(io.Writer, []probe.Result) error
	switch *output {
	case "json":
		write = writeJSON
	default:
		write = writeTable
	}
	if err := write(stdout, results); err != nil {
		return err
	}
	for _, r := range results {
		if r.Verdict == probe.Failed {
			return errTargetsFailed
		}
	}
	return nil
}

// readTargets parses the command-line targets. "-" stands for stdin: one
// target per line, blank lines and lines starting with # skipped.
func readTargets(args []string) ([]probe.Target, error) {
	var raw []string
	for _, a := range args {
		if a != "-" {
			raw = append(raw, a)
			continue
		}
		sc := bufio.NewScanner(stdin)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				raw = append(raw, line)
			}
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("reading targets from stdin: %w", err)
		}
	}
	if len(raw) == 0 {
		return nil, usageErrorf(`no targets (run "pqq scan -h")`)
	}
	targets := make([]probe.Target, len(raw))
	for i, s := range raw {
		t, err := probe.ParseTarget(s)
		if err != nil {
			return nil, usageError{err}
		}
		targets[i] = t
	}
	return targets, nil
}

// scanAll scans the targets, at most concurrency at a time, and returns the
// results in the order of targets.
func scanAll(ctx context.Context, targets []probe.Target, opts probe.Options, concurrency int) []probe.Result {
	results := make([]probe.Result, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = scanTarget(ctx, t, opts)
		}()
	}
	wg.Wait()
	return results
}

func writeTable(w io.Writer, results []probe.Result) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tVERDICT\tTLS\tNEGOTIATED\tPQ GROUPS SUPPORTED")
	for _, r := range results {
		if r.Handshake == nil {
			fmt.Fprintf(tw, "%s\t%s\t-\t-\t%s\n", r.Target, r.Verdict, r.Error)
			continue
		}
		pq := "-"
		if names := groupNames(r.SupportedPQ()); len(names) > 0 {
			pq = strings.Join(names, ", ")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			r.Target, r.Verdict, r.Handshake.VersionName, groupName(r.Handshake.Group), pq)
	}
	return tw.Flush()
}

// writeJSON prints one JSON object per line, so the output can be piped into
// jq or read line by line.
func writeJSON(w io.Writer, results []probe.Result) error {
	enc := json.NewEncoder(w)
	for _, r := range results {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

func groupName(g probe.Group) string {
	switch {
	case g.Name != "":
		return g.Name
	case g.ID == 0:
		return "-" // no (EC)DHE key exchange
	}
	return fmt.Sprintf("0x%04X", g.ID)
}

func groupNames(groups []probe.Group) []string {
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = groupName(g)
	}
	return names
}
