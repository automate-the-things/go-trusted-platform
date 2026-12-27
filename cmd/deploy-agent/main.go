// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

// Command deploy-agent is the QUIC deploy agent (#1700): it runs on a
// deploy target in place of an SSH server and serves the bootstrap
// deployer's Run, CopyFileStream and StatRemote over mutually
// authenticated TLS 1.3. configs/os/deploy-agent.service runs it under
// systemd; docs/bootstrap/remote-deploy.md describes it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/deployer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/deployer/quicagent"
)

// config is the agent's command line.
type config struct {
	listen   string
	certPath string
	keyPath  string
	clientCA string
	// deployers are the DNS SANs a deployer's client leaf must carry
	// one of.
	deployers []string
}

// errUsage is a command line the agent cannot run with.
var errUsage = errors.New("usage")

func parseArgs(args []string, stderr io.Writer) (config, error) {
	var c config
	fs := flag.NewFlagSet("deploy-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.listen, "listen", fmt.Sprintf(":%d", deployer.DefaultAgentPort), "UDP address the agent listens on")
	fs.StringVar(&c.certPath, "cert", "", "PEM certificate the agent presents (required)")
	fs.StringVar(&c.keyPath, "key", "", "PEM private key of the agent certificate (required)")
	fs.StringVar(&c.clientCA, "client-ca", "", "PEM CA bundle a deployer's client certificate must chain to (required)")
	fs.Func("deployer", "deployer name a client certificate must carry as a DNS SAN (required; repeatable or comma-separated)", func(v string) error {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				c.deployers = append(c.deployers, name)
			}
		}
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return c, fmt.Errorf("%w: %v", errUsage, err)
	}
	if fs.NArg() != 0 {
		return c, fmt.Errorf("%w: unexpected arguments %q", errUsage, fs.Args())
	}
	for _, f := range []struct{ name, value string }{
		{"cert", c.certPath}, {"key", c.keyPath}, {"client-ca", c.clientCA},
	} {
		if f.value == "" {
			return c, fmt.Errorf("%w: -%s is required", errUsage, f.name)
		}
	}
	if len(c.deployers) == 0 {
		return c, fmt.Errorf("%w: -deployer is required", errUsage)
	}
	return c, nil
}

// run serves the agent until ctx is done. ready, when not nil, receives
// the bound address.
func run(ctx context.Context, args []string, stderr io.Writer, ready func(net.Addr)) error {
	if len(args) > 0 && args[0] == "csr" {
		return runCSR(args[1:], stderr)
	}
	c, err := parseArgs(args, stderr)
	if err != nil {
		return err
	}
	tlsConf, err := quicagent.ServerTLSConfig(c.certPath, c.keyPath, c.clientCA)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	return quicagent.ListenAndServe(ctx, c.listen, tlsConf, c.deployers, logger, ready)
}

// runCSR is `deploy-agent csr -key <path> -out <path> -name <dns>`: it
// writes a certificate request naming the -name values as DNS SANs, for
// the key at -key (created as a P-256 key, mode 0600, when it does not
// exist), and exits. On the target it requests the agent's certificate;
// on the operator's machine, the deployer's client certificate.
func runCSR(args []string, stderr io.Writer) error {
	var keyPath, outPath string
	var names []string
	fs := flag.NewFlagSet("deploy-agent csr", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&keyPath, "key", "", "PEM private key; created (P-256, mode 0600) when missing, kept when present (required)")
	fs.StringVar(&outPath, "out", "", "path the PEM certificate request is written to (required)")
	fs.Func("name", "DNS name the request carries as a SAN (required; repeatable or comma-separated; the first is the CN)", func(v string) error {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, name)
			}
		}
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments %q", errUsage, fs.Args())
	}
	for _, f := range []struct{ name, value string }{{"key", keyPath}, {"out", outPath}} {
		if f.value == "" {
			return fmt.Errorf("%w: csr -%s is required", errUsage, f.name)
		}
	}
	if len(names) == 0 {
		return fmt.Errorf("%w: csr -name is required", errUsage)
	}
	return quicagent.WriteCSR(keyPath, outPath, names)
}

func main() {
	os.Exit(mainCode())
}

// mainCode runs the agent and returns the process exit code, so the deferred
// signal stop runs before main calls os.Exit.
func mainCode() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr, nil); err != nil {
		fmt.Fprintf(os.Stderr, "deploy-agent: %v\n", err)
		if errors.Is(err, errUsage) {
			return 2
		}
		return 1
	}
	return 0
}
