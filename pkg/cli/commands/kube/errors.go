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

// Package kube is the `platformctl kube` command group (SPEC row
// kubernetes-commands): assess, import and cluster. The group is compiled only
// under the shared `kubernetes` build tag; without it NewCommand returns a
// stub whose every invocation fails with ErrNotBuilt.
//
// The group links no Kubernetes module in either tag state. Manifests and
// rendered charts are read as plain YAML or JSON documents; a live cluster is
// read by a separate binary, the reader plugin (ReaderName), which platformctl
// runs and whose standard output is read as manifests.
package kube

import (
	"errors"
	"fmt"
)

// BuildTag is the shared build tag that carries the group.
const BuildTag = "kubernetes"

// ErrNotBuilt is returned by every invocation of the stub group, that is, by a
// platformctl built without the `kubernetes` tag.
var ErrNotBuilt = errors.New("platformctl kube is not built into this binary: " +
	"Kubernetes support sits behind the `kubernetes` build tag, which the server build " +
	"carries and device and appliance profiles leave out; rebuild with -tags kubernetes " +
	"(make build WITH_KUBERNETES=1)")

// ErrNoInput is returned when a verb that reads objects is given neither a
// manifest path nor a kubeconfig.
var ErrNoInput = errors.New("no input: name manifest files or directories " +
	"(- for standard input), or a live cluster with --kubeconfig")

// ErrReaderNotFound is returned when a live cluster is asked for and the
// reader plugin cannot be found.
var ErrReaderNotFound = errors.New("the live-cluster reader plugin " + ReaderName +
	" was not found: install it next to platformctl or on PATH, or name it with --reader or " +
	ReaderEnv)

// ReaderName is the file name of the live-cluster reader plugin.
const ReaderName = "platformctl-kube-reader"

// ReaderEnv names the environment variable that overrides the reader path.
const ReaderEnv = "PLATFORMCTL_KUBE_READER"

// NotShippedError is returned by a verb whose engine belongs to a SPEC row
// that has not shipped: the group reads and validates the input, then stops
// with this error naming the row.
type NotShippedError struct {
	Verb string
	Row  string
}

func (e *NotShippedError) Error() string {
	return fmt.Sprintf("platformctl kube %s: the engine is SPEC row %s, which has not shipped", e.Verb, e.Row)
}

// ManifestError names the source and document that could not be read.
type ManifestError struct {
	Source string
	Doc    int
	Err    error
}

func (e *ManifestError) Error() string {
	if e.Doc > 0 {
		return fmt.Sprintf("%s: document %d: %v", e.Source, e.Doc, e.Err)
	}
	return fmt.Sprintf("%s: %v", e.Source, e.Err)
}

func (e *ManifestError) Unwrap() error { return e.Err }

// ReaderError is returned when the reader plugin exits non-zero.
type ReaderError struct {
	Path   string
	Err    error
	Stderr string
}

func (e *ReaderError) Error() string {
	if e.Stderr != "" {
		return fmt.Sprintf("live-cluster reader %s: %v: %s", e.Path, e.Err, e.Stderr)
	}
	return fmt.Sprintf("live-cluster reader %s: %v", e.Path, e.Err)
}

func (e *ReaderError) Unwrap() error { return e.Err }
