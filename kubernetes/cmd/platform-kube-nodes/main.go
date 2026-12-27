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

// Command platform-kube-nodes takes a node of a cluster out of service, and
// waits for one to come into service, for the upgrade of a cluster (SPEC row
// kubernetes-upgrade):
//
//	platform-kube-nodes cordon|drain|wait-ready --kubeconfig <path> [--timeout <d>] <node>
//
// It prints nothing when it succeeds. A failure is one JSON line on stderr and
// a non-zero exit; no failure holds anything of the kubeconfig.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/jeremyhahn/go-trusted-platform/kubernetes/nodes"
)

const usage = "usage: platform-kube-nodes cordon|drain|wait-ready --kubeconfig <path> [--timeout <d>] <node>"

const defaultTimeout = 10 * time.Minute

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		report(os.Stderr, err)
		stop()
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	verb := args[0]
	switch verb {
	case "cordon", "drain", "wait-ready":
	default:
		return errors.New(usage)
	}
	flags := flag.NewFlagSet(verb, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	kubeconfig := flags.String("kubeconfig", "", "kubeconfig that may cordon and drain")
	timeout := flags.Duration("timeout", defaultTimeout, "time limit")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 1 || flags.Arg(0) == "" {
		return errors.New(usage)
	}
	if *kubeconfig == "" {
		return errors.New("--kubeconfig is required: " + usage)
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be more than zero: " + usage)
	}
	client, err := newClient(*kubeconfig)
	if err != nil {
		return err
	}
	node := flags.Arg(0)
	switch verb {
	case "drain":
		return nodes.Drain(ctx, client, node, *timeout)
	case "wait-ready":
		return nodes.WaitReady(ctx, client, node, *timeout)
	default:
		ctx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		return nodes.Cordon(ctx, client, node)
	}
}

// newClient reads the one file it is given: an empty kubeconfig does not fall
// back to the credential of the Pod or the environment. Its errors leave out
// their cause, which may quote the file.
func newClient(path string) (kubernetes.Interface, error) {
	unusable := fmt.Errorf("kubeconfig %s: not a usable kubeconfig", path)
	file, err := clientcmd.LoadFromFile(path)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			return nil, fmt.Errorf("kubeconfig %s: %w", path, pathErr.Err)
		}
		return nil, unusable
	}
	if err := clientcmd.ResolveLocalPaths(file); err != nil {
		return nil, unusable
	}
	cfg, err := clientcmd.NewDefaultClientConfig(*file, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, unusable
	}
	// The API server limits the requests, which are made one at a time. The
	// client's own limit would fail a drain early, near its time limit.
	cfg.QPS = -1
	// A warning of the API server would be a second line on stderr.
	cfg.WarningHandler = rest.NoWarnings{}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, unusable
	}
	return client, nil
}

// failure is the JSON line. Error is "drain-blocked", "unmanaged-pods" or
// "failed"; only the first two name a node and Pods.
type failure struct {
	Error   string   `json:"error"`
	Message string   `json:"message"`
	Node    string   `json:"node,omitempty"`
	Pods    []string `json:"pods,omitempty"`
}

func report(w io.Writer, err error) {
	f := failure{Error: "failed", Message: err.Error()}
	var (
		blocked   *nodes.DrainBlockedError
		unmanaged *nodes.UnmanagedPodError
		request   *url.Error
	)
	switch {
	case errors.As(err, &blocked):
		f.Error, f.Node, f.Pods = "drain-blocked", blocked.Node, blocked.Pods
	case errors.As(err, &unmanaged):
		f.Error, f.Node, f.Pods = "unmanaged-pods", unmanaged.Node, unmanaged.Pods
	case errors.As(err, &request):
		f.Message = "no answer from the API server: " + reason(request)
	}
	_ = json.NewEncoder(w).Encode(f) // stderr is the last place to report to
}

// reason says why a request failed, without the server's address, which the
// text of the error holds and which is part of the kubeconfig.
func reason(err *url.Error) string {
	var errno syscall.Errno
	switch {
	case errors.As(err, &errno):
		return errno.Error()
	case err.Timeout():
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	default:
		return "the connection or its TLS handshake failed"
	}
}
