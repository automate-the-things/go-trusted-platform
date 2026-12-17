// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package arch_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// refusingServiceVerbs are the daemon service verbs row daemon (#3329)
// removed: every service the daemon lists is a subsystem it owns for the
// life of the process, so start, stop and restart refused every call.
var refusingServiceVerbs = []string{"StartService", "StopService", "RestartService"}

// platformDaemonBlock returns the body of the PlatformDaemon service in
// daemon.proto, comments stripped.
func platformDaemonBlock(t *testing.T, root string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "pkg", "api", "grpc", "proto", "daemon.proto"))
	if err != nil {
		t.Fatalf("read daemon.proto: %v", err)
	}
	text := string(raw)
	start := strings.Index(text, "service PlatformDaemon {")
	if start < 0 {
		t.Fatal("daemon.proto declares no PlatformDaemon service")
	}
	end := strings.Index(text[start:], "\n}")
	if end < 0 {
		t.Fatal("PlatformDaemon service block is not closed")
	}
	var b strings.Builder
	for _, line := range strings.Split(text[start:start+end], "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// TestNoServiceVerbThatOnlyRefuses holds the daemon to listing and status
// for its services: no transport offers a start, stop or restart that can
// only refuse. The proto declares none, the generated client carries none,
// and the REST route table mounts none.
func TestNoServiceVerbThatOnlyRefuses(t *testing.T) {
	root := moduleRoot(t)

	block := platformDaemonBlock(t, root)
	for _, verb := range refusingServiceVerbs {
		if regexp.MustCompile(`\brpc\s+` + verb + `\s*\(`).MatchString(block) {
			t.Errorf("daemon.proto PlatformDaemon declares rpc %s, a verb that only refuses", verb)
		}
	}
	for _, kept := range []string{"ListServices", "GetServiceStatus"} {
		if !regexp.MustCompile(`\brpc\s+` + kept + `\s*\(`).MatchString(block) {
			t.Errorf("daemon.proto PlatformDaemon lost rpc %s; listing and status stay", kept)
		}
	}

	gen, err := os.ReadFile(filepath.Join(root, "sdk", "go", "gen", "daemon_grpc.pb.go"))
	if err != nil {
		t.Fatalf("read daemon_grpc.pb.go: %v", err)
	}
	for _, verb := range refusingServiceVerbs {
		if strings.Contains(string(gen), "PlatformDaemon_"+verb+"_FullMethodName") {
			t.Errorf("sdk/go/gen still generates PlatformDaemon %s", verb)
		}
	}

	routes, err := os.ReadFile(filepath.Join(root, "pkg", "webservice", "v1", "testdata", "routes.golden"))
	if err != nil {
		t.Fatalf("read routes.golden: %v", err)
	}
	for _, line := range strings.Split(string(routes), "\n") {
		for _, suffix := range []string{"/start", "/stop", "/restart"} {
			if strings.HasPrefix(line, "POST /api/v1/platform/services/") && strings.HasSuffix(line, suffix) {
				t.Errorf("REST still mounts %q, a service verb that only refuses", line)
			}
		}
	}
}
