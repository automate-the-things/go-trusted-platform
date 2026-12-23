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

package bmc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
)

const (
	redirectResetPath  = "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset"
	redirectTargetPath = "/redfish/v1/redirected"
	redirectMovedPath  = "/redfish/v1/moved"
)

// redirectingRedfish is the mock Redfish BMC with the reset action answered
// by a redirect of the given status to redirectTargetPath, which counts the
// requests it sees and answers 200. A GET of redirectMovedPath is
// redirected to the system resource.
type redirectingRedfish struct {
	server *httptest.Server
	status atomic.Int32
	hits   atomic.Int32
}

func newRedirectingRedfish(t *testing.T) *redirectingRedfish {
	t.Helper()
	mux, _ := mockRedfishMux(t)
	r := &redirectingRedfish{}
	r.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case redirectResetPath:
			if code := int(r.status.Load()); code != 0 {
				http.Redirect(w, req, redirectTargetPath, code)
				return
			}
		case redirectTargetPath:
			r.hits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		case redirectMovedPath:
			http.Redirect(w, req, "/redfish/v1/Systems/1", http.StatusFound)
			return
		}
		mux.ServeHTTP(w, req)
	}))
	t.Cleanup(r.server.Close)
	return r
}

// client builds a Redfish client through newRedfishClient, so it carries
// the http.Client newRedfishTransport builds.
func (r *redirectingRedfish) client(t *testing.T) *redfishClient {
	t.Helper()
	u, err := url.Parse(r.server.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("server port: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(r.server.Certificate())
	c, err := newRedfishClient(&Config{
		Address:  u.Hostname(),
		Port:     port,
		Username: "admin",
		Password: "password",
		Protocol: ProtocolRedfish,
		TLS: &fakeTLSProvider{cfg: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}},
	}, slog.Default())
	if err != nil {
		t.Fatalf("newRedfishClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestRedfishTransport_PowerCommandRedirectFails(t *testing.T) {
	ops := map[string]func(*redfishClient, context.Context) error{
		"PowerOn":    (*redfishClient).PowerOn,
		"PowerOff":   (*redfishClient).PowerOff,
		"PowerReset": (*redfishClient).PowerReset,
		"PowerCycle": (*redfishClient).PowerCycle,
	}
	for _, code := range []int{
		http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
	} {
		for name, op := range ops {
			t.Run(fmt.Sprintf("%s/%d", name, code), func(t *testing.T) {
				bmc := newRedirectingRedfish(t)
				bmc.status.Store(int32(code))
				c := bmc.client(t)
				if err := op(c, context.Background()); err == nil {
					t.Fatalf("%s answered by %d returned nil, want an error", name, code)
				}
				if n := bmc.hits.Load(); n != 0 {
					t.Fatalf("redirect target saw %d requests, want 0", n)
				}
			})
		}
	}
}

func TestRedfishTransport_RedirectedReadFollowed(t *testing.T) {
	bmc := newRedirectingRedfish(t)
	c := bmc.client(t)
	var sys redfishSystem
	status, err := c.transport.doJSON(context.Background(), http.MethodGet, redirectMovedPath, nil, &sys)
	if err != nil {
		t.Fatalf("redirected GET: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("redirected GET status = %d, want 200", status)
	}
	if sys.PowerState == "" {
		t.Fatal("redirected GET decoded no system resource")
	}
}
