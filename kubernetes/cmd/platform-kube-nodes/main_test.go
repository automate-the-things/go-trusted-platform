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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/kubernetes/nodes"
)

func writeKubeconfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func kubeconfigFor(t *testing.T, server string) string {
	t.Helper()
	return writeKubeconfig(t, fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: c
clusters: [{name: k, cluster: {server: %q}}]
users: [{name: u, user: {}}]
contexts: [{name: c, context: {cluster: k, user: u}}]
`, server))
}

// reported is the one JSON line that report writes for the error.
func reported(t *testing.T, err error) (failure, string) {
	t.Helper()
	var out bytes.Buffer
	report(&out, err)
	line := out.String()
	if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
		t.Fatalf("not one line: %q", line)
	}
	var f failure
	if err := json.Unmarshal(out.Bytes(), &f); err != nil {
		t.Fatalf("%v: %q", err, line)
	}
	return f, line
}

func TestRunRefusesBadCommandLines(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "kubeconfig")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "usage:"},
		{[]string{"delete", "--kubeconfig", missing, "n"}, "usage:"},
		{[]string{"drain", "--bogus", "n"}, "usage:"},
		{[]string{"drain", "--kubeconfig", missing}, "usage:"},
		{[]string{"drain", "--kubeconfig", missing, ""}, "usage:"},
		{[]string{"drain", "--kubeconfig", missing, "n", "extra"}, "usage:"},
		{[]string{"drain", "--kubeconfig", missing, "--timeout", "0s", "n"}, "--timeout must be more than zero"},
		{[]string{"drain", "n"}, "--kubeconfig is required"},
		{[]string{"drain", "--kubeconfig", missing, "n"}, "kubeconfig " + missing},
	} {
		err := run(context.Background(), tc.args)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("run %v: got %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestReport_TypedFailures(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want failure
	}{
		{&nodes.DrainBlockedError{Node: "n", Pods: []string{"a/b"}}, failure{Error: "drain-blocked", Node: "n", Pods: []string{"a/b"}}},
		{&nodes.UnmanagedPodError{Node: "n", Pods: []string{"a/b"}}, failure{Error: "unmanaged-pods", Node: "n", Pods: []string{"a/b"}}},
		{errors.New("two\nlines"), failure{Error: "failed"}},
	} {
		tc.want.Message = tc.err.Error()
		if got, _ := reported(t, fmt.Errorf("%w", tc.err)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("got %+v, want %+v", got, tc.want)
		}
	}
}

func TestRun_CordonAndWaitReadyReachTheAPIServer(t *testing.T) {
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"Node","apiVersion":"v1","metadata":{"name":"worker-1"},
			"status":{"conditions":[{"type":"Ready","status":"True"}]}}`)
	}))
	defer srv.Close()
	path := kubeconfigFor(t, srv.URL)
	for _, verb := range []string{"cordon", "wait-ready"} {
		if err := run(context.Background(), []string{verb, "--kubeconfig", path, "--timeout", "30s", "worker-1"}); err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
	}
	want := []string{
		`PATCH /api/v1/nodes/worker-1 {"spec":{"unschedulable":true}}`,
		"GET /api/v1/nodes/worker-1",
	}
	if !reflect.DeepEqual(requests, want) {
		t.Errorf("requests: got %q, want %q", requests, want)
	}
}

// What a kubeconfig holds is never in a failure, whichever part of it fails.
func TestRun_DrainRefusesANodeThatIsNotCordoned(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/nodes/worker-1" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"Node","apiVersion":"v1","metadata":{"name":"worker-1"}}`)
	}))
	defer srv.Close()
	err := run(context.Background(), []string{"drain", "--kubeconfig", kubeconfigFor(t, srv.URL), "worker-1"})
	if err == nil || !strings.Contains(err.Error(), "not cordoned") {
		t.Errorf("got %v, want the refusal of the drain", err)
	}
}

func TestReport_RequestWithoutAnAnswer(t *testing.T) {
	for want, cause := range map[string]error{
		"timed out": context.DeadlineExceeded,
		"cancelled": context.Canceled,
		"the connection or its TLS handshake failed": errors.New("certificate is valid for do-not-print"),
	} {
		err := fmt.Errorf("cordon: %w", &url.Error{Op: "Patch", URL: "https://do-not-print", Err: cause})
		got, _ := reported(t, err)
		if msg := "no answer from the API server: " + want; got.Error != "failed" || got.Message != msg {
			t.Errorf("got %+v, want the message %q", got, msg)
		}
	}
}

func TestFailuresPrintNothingOfTheKubeconfig(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	address := strings.TrimPrefix(srv.URL, "http://")
	srv.Close() // nothing listens there now
	const content = "do-not-print"
	for name, tc := range map[string]struct {
		path, secret, want string
	}{
		"unreachable server": {kubeconfigFor(t, "http://"+address), address, "connection refused"},
		"not a kubeconfig":   {writeKubeconfig(t, "clusters: "+content), content, "not a usable kubeconfig"},
		"bad server":         {kubeconfigFor(t, "http://"+content+":port"), content, "not a usable kubeconfig"},
		"empty":              {writeKubeconfig(t, ""), "localhost", "not a usable kubeconfig"},
	} {
		t.Run(name, func(t *testing.T) {
			err := run(context.Background(), []string{"cordon", "--kubeconfig", tc.path, "--timeout", "30s", "worker-1"})
			if err == nil {
				t.Fatal("no failure")
			}
			f, line := reported(t, err)
			if strings.Contains(line, tc.secret) {
				t.Errorf("the failure holds %q of the kubeconfig: %s", tc.secret, line)
			}
			if !strings.Contains(f.Message, tc.want) {
				t.Errorf("got %q, want it to say %q", f.Message, tc.want)
			}
		})
	}
}
