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

//go:build kubernetes

package kube

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ClusterSource names a live cluster for the reader plugin.
type ClusterSource struct {
	// Kubeconfig is the path of a read-only kubeconfig.
	Kubeconfig string
	// Context is the kubeconfig context; empty means its current context.
	Context string
	// Namespace limits the read to one namespace; empty means all.
	Namespace string
}

// readerArgs is the plugin's command line: `read --kubeconfig <path>
// [--context <name>] [--namespace <ns>]`. The plugin writes every object it
// can list as a YAML or JSON multi-document stream on stdout and exits zero,
// or exits non-zero with the reason on stderr.
func (s ClusterSource) readerArgs() []string {
	args := []string{"read", "--kubeconfig", s.Kubeconfig}
	if s.Context != "" {
		args = append(args, "--context", s.Context)
	}
	if s.Namespace != "" {
		args = append(args, "--namespace", s.Namespace)
	}
	return args
}

// lookPath and executable are seams for tests.
var (
	lookPath   = exec.LookPath
	executable = os.Executable
)

// FindReader returns the reader plugin's path: the explicit path if given,
// else $PLATFORMCTL_KUBE_READER, else ReaderName next to the running
// platformctl, else ReaderName on PATH.
func FindReader(explicit string) (string, error) {
	if explicit != "" {
		return checkReader(explicit)
	}
	if env := os.Getenv(ReaderEnv); env != "" {
		return checkReader(env)
	}
	if self, err := executable(); err == nil {
		beside := filepath.Join(filepath.Dir(self), ReaderName)
		if p, err := checkReader(beside); err == nil {
			return p, nil
		}
	}
	p, err := lookPath(ReaderName)
	if err != nil {
		return "", ErrReaderNotFound
	}
	return p, nil
}

func checkReader(p string) (string, error) {
	info, err := os.Stat(p)
	if err != nil {
		return "", errors.Join(ErrReaderNotFound, err)
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return "", errors.Join(ErrReaderNotFound, errors.New(p+" is not an executable file"))
	}
	return p, nil
}

// ReadCluster runs the reader plugin at path against the cluster and reads its
// output as manifests.
func ReadCluster(ctx context.Context, path string, src ClusterSource) ([]Object, error) {
	if src.Kubeconfig == "" {
		return nil, ErrNoInput
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, src.readerArgs()...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, &ReaderError{Path: path, Err: err, Stderr: strings.TrimSpace(stderr.String())}
	}
	// The reader emits each resource on its own, never a custom resource's
	// list: only the built-in list identities apply, so a custom resource
	// whose kind ends in List is the object it is, whatever a CRD declares.
	docs, err := decodeStream("cluster", &stdout)
	if err != nil {
		return nil, err
	}
	return expand(docs, nil)
}
