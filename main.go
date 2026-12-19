// Command pqq checks whether TLS listeners are ready for post-quantum cryptography.
//
//	pqq version   print the version
package main

import (
	"fmt"
	"io"
	"os"
)

const usage = `pqq: check post-quantum readiness of TLS listeners

Usage:
  pqq version   print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes one pqq command and returns the process exit code: 0 on success
// (and for -h), 2 for a bad command line.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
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
}
