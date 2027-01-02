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

//go:build integration

package helpers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/services/gate"
)

// GateRefusedError reports that platformd's pre-unseal gate refused the
// operator's secret.
type GateRefusedError struct {
	// Path is the gate's route.
	Path string
	// Status is the HTTP status of the answer.
	Status int
	// Body is the answer's body.
	Body string
}

func (e *GateRefusedError) Error() string {
	return fmt.Sprintf("the gate refused POST %s with status %d: %s", e.Path, e.Status, e.Body)
}

// AnswerGate does the operator's part of a start of platformd on a node whose
// store no TPM seals. When the gate waits on the daemon's Unix socket, it
// sends secret: to /init on a new data directory, and to /unseal afterwards.
// It reports whether the gate took the secret. A socket that serves no gate,
// because platformd has not bound it yet or is past the gate, is false and no
// error, so a caller that polls for a ready daemon calls it on every turn. One
// start can ask twice, when platformd provisions the TPM in between.
func AnswerGate(ctx context.Context, socketPath, secret string) (bool, error) {
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	client := &http.Client{Transport: transport}

	switch gateState(ctx, client) {
	case rest.PlatformStateUninitialized:
		operator, err := gate.NewClient("unix://" + socketPath)
		if err != nil {
			return false, err
		}
		if _, err := operator.Init(ctx, &gate.InitRequest{SOPIN: secret, UserPIN: secret, Hostname: "localhost"}); err != nil {
			return false, err
		}
		return true, nil
	case rest.PlatformStateSealed:
		if err := postUnseal(ctx, client, secret); err != nil {
			return false, err
		}
		return true, nil
	default:
		return false, nil
	}
}

// gateState returns the state the gate reports, or "" when no gate answers.
func gateState(ctx context.Context, client *http.Client) rest.PlatformState {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://gate/healthz", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	var health rest.BarrierHealthResponse
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&health) != nil {
		return ""
	}
	return health.State
}

func postUnseal(ctx context.Context, client *http.Client, secret string) error {
	payload, err := json.Marshal(&rest.BarrierUnsealRequest{Secret: secret})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://gate/unseal", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		return &GateRefusedError{Path: "/unseal", Status: resp.StatusCode, Body: string(body)}
	}
	return nil
}
