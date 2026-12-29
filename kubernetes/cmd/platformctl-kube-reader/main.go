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

// Command platformctl-kube-reader is the live-cluster reader plugin of
// `platformctl kube` (SPEC row kubernetes-commands):
//
//	platformctl-kube-reader read --kubeconfig <path> [--context <name>] [--namespace <ns>]
//
// It lists every listable object of the cluster and writes it to stdout as a
// JSON document stream, or exits non-zero with the reason on stderr. It only
// reads; give it a read-only kubeconfig.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/jeremyhahn/go-trusted-platform/kubernetes/reader"
)

const usage = "usage: platformctl-kube-reader read --kubeconfig <path> [--context <name>] [--namespace <ns>]"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		stop()
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "read" {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("read", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	kubeconfig := fs.String("kubeconfig", "", "read-only kubeconfig")
	kubeContext := fs.String("context", "", "kubeconfig context")
	namespace := fs.String("namespace", "", "one namespace (default: all)")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
		return errors.New(usage)
	}
	if *kubeconfig == "" {
		return errors.New("--kubeconfig is required: " + usage)
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		&clientcmd.ClientConfigLoadingRules{ExplicitPath: *kubeconfig},
		&clientcmd.ConfigOverrides{CurrentContext: *kubeContext},
	).ClientConfig()
	if err != nil {
		return fmt.Errorf("kubeconfig %s: %w", *kubeconfig, err)
	}
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	meta, err := metadata.NewForConfig(cfg)
	if err != nil {
		return err
	}
	lists, err := reader.Discover(disc)
	if err != nil {
		return err
	}
	gvrs := reader.Resources(lists, *namespace != "")
	out := bufio.NewWriter(stdout)
	if err := reader.Read(ctx, dyn, meta, gvrs, *namespace, out); err != nil {
		return err
	}
	return out.Flush()
}
