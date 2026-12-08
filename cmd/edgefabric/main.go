package main

import (
	"fmt"
	"os"
	"runtime"
)

var version = "0.1.0-dev"

func usage() {
	fmt.Fprintf(os.Stderr, `edgefabric %s (%s) — reverse edge transport & native EDG2 dedup

Usage:
  edgefabric version
  edgefabric edge [flags]
  edgefabric lan  [flags]
  edgefabric dial [flags]

Run "edgefabric <subcommand> -h" for subcommand flags.
`, version, runtime.Version())
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Printf("edgefabric %s (%s)\n", version, runtime.Version())
	case "-h", "--help", "help":
		usage()
	case "edge":
		if err := runEdge(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "edgefabric edge: %v\n", err)
			os.Exit(1)
		}
	case "lan":
		if err := runLan(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "edgefabric lan: %v\n", err)
			os.Exit(1)
		}
	case "dial":
		if err := runDial(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "edgefabric dial: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}
