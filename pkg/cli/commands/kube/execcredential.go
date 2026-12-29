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
	"crypto/tls"
	"encoding/json"
	"io"
	"os"
	"time"
)

// The types below are the platform's own statement of the credential plugin
// format, docs/reference/kubernetes/client-credential-plugins.md: the group
// links no Kubernetes module.

// execInfo is what is read of the request in ExecInfoEnv.
type execInfo struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

// execCredential is the answer.
type execCredential struct {
	APIVersion string               `json:"apiVersion"`
	Kind       string               `json:"kind"`
	Status     execCredentialStatus `json:"status"`
}

type execCredentialStatus struct {
	ExpirationTimestamp   string `json:"expirationTimestamp"`
	ClientCertificateData string `json:"clientCertificateData"`
	ClientKeyData         string `json:"clientKeyData"`
}

// CheckExecInfo reads kubectl's request from ExecInfoEnv and returns an
// *ExecInfoError when WriteExecCredential does not answer in the form it asks
// for. An absent or empty variable is accepted: the plugin was then run by
// hand.
func CheckExecInfo() error {
	request := os.Getenv(ExecInfoEnv)
	if request == "" {
		return nil
	}
	var info execInfo
	if err := json.Unmarshal([]byte(request), &info); err != nil {
		return &ExecInfoError{Err: err}
	}
	if info.APIVersion != execAPIVersion || info.Kind != execKind {
		return &ExecInfoError{Version: info.APIVersion, Kind: info.Kind}
	}
	return nil
}

// WriteExecCredential writes the ExecCredential answer to w: the client
// certificate with any intermediates after it, its key, both in PEM, and the
// certificate's own end. A certificate and a key that do not belong together
// are refused with an *ExecCredentialError, and nothing is written.
func WriteExecCredential(w io.Writer, chainPEM, keyPEM []byte) error {
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return &ExecCredentialError{Err: err}
	}
	answer, err := json.Marshal(execCredential{
		APIVersion: execAPIVersion,
		Kind:       execKind,
		Status: execCredentialStatus{
			ExpirationTimestamp:   pair.Leaf.NotAfter.UTC().Format(time.RFC3339),
			ClientCertificateData: string(chainPEM),
			ClientKeyData:         string(keyPEM),
		},
	})
	if err != nil {
		return &ExecCredentialError{Err: err}
	}
	if _, err := w.Write(append(answer, '\n')); err != nil {
		return &ExecCredentialError{Err: err}
	}
	return nil
}
