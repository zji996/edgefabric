package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

var version = "0.1.0-dev"

func usage() {
	fmt.Fprintf(os.Stderr, `anytls-console %s (%s) — multi-key AnyTLS server & embedded Web console

Usage:
  anytls-console version
  anytls-console serve         [flags]
  anytls-console reset-admin   [flags]
  anytls-console import-legacy [flags]

Run "anytls-console <subcommand> -h" for subcommand flags.
`, version, runtime.Version())
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Printf("anytls-console %s (%s)\n", version, runtime.Version())
	case "-h", "--help", "help":
		usage()
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := runServe(ctx, os.Args[2:], os.Stdout, os.Stderr, nil); err != nil {
			fmt.Fprintf(os.Stderr, "anytls-console serve: %v\n", err)
			os.Exit(1)
		}
	case "reset-admin":
		if err := runResetAdmin(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "anytls-console reset-admin: %v\n", err)
			os.Exit(1)
		}
	case "import-legacy":
		if err := runImportLegacy(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "anytls-console import-legacy: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}
