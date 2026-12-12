//go:build ignore

// Command e2e-init is the only content of the container image the web
// real-server suite runs (#2045): web/e2e/real-server/global-setup.ts builds
// it with CGO_ENABLED=0, so the image needs no libc and nothing is pulled
// from a network.
//
// With no argument it waits for SIGTERM or SIGINT and exits 0, so the
// container stays running while a test reads, execs into and attests it.
// With "echo <text>..." it prints the text and exits; invoked as echo (the
// image links /bin/echo to it) it prints its arguments.
//
// The build constraint keeps it out of ./... (it is built by file path).
package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

func main() {
	args := os.Args[1:]
	if filepath.Base(os.Args[0]) == "echo" {
		fmt.Println(strings.Join(args, " "))
		return
	}
	if len(args) > 0 {
		if args[0] == "echo" {
			fmt.Println(strings.Join(args[1:], " "))
			return
		}
		fmt.Fprintf(os.Stderr, "e2e-init: unknown command %q\n", args[0])
		os.Exit(2)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
}
