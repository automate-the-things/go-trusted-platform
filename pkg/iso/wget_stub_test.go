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

package iso

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for wget: the installer's shell
// functions fetch with wget (busybox wget on the target image), and a CI host
// need not have one. Run under the name "wget" (a symlink from wgetPath), the
// binary fetches like wget; otherwise it runs the tests.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "wget" {
		os.Exit(wgetStub(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// wgetStub fetches the URL in args the way the installer's wget calls do:
// -q/--quiet, -O <file> (or -O- for stdout, combined as -qO-), -T <n> or
// --timeout=<n>. Any error or non-2xx status exits 1, so a failed fetch fails
// the script as a real wget does.
func wgetStub(args []string) int {
	out := ""
	url := ""
	timeout := 30 * time.Second
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-q" || a == "--quiet" || a == "--no-check-certificate" || strings.HasPrefix(a, "--ca-certificate="):
		case a == "-O" || a == "-qO" || a == "-T":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "wget: %s needs a value\n", a)
				return 1
			}
			i++
			if a == "-T" {
				timeout = wgetSeconds(args[i], timeout)
			} else {
				out = args[i]
			}
		case strings.HasPrefix(a, "-qO"):
			out = strings.TrimPrefix(a, "-qO")
		case strings.HasPrefix(a, "-O"):
			out = strings.TrimPrefix(a, "-O")
		case strings.HasPrefix(a, "--timeout="):
			timeout = wgetSeconds(strings.TrimPrefix(a, "--timeout="), timeout)
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(os.Stderr, "wget: unsupported option %s\n", a)
			return 1
		default:
			url = a
		}
	}
	if url == "" {
		fmt.Fprintln(os.Stderr, "wget: missing URL")
		return 1
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wget: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		fmt.Fprintf(os.Stderr, "wget: server returned error: HTTP %d\n", resp.StatusCode)
		return 1
	}
	var w io.Writer = os.Stdout
	if out != "" && out != "-" {
		f, err := os.Create(out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "wget: %v\n", err)
			return 1
		}
		defer f.Close()
		w = f
	} else if out == "" {
		f, err := os.Create(filepath.Base(resp.Request.URL.Path))
		if err != nil {
			fmt.Fprintf(os.Stderr, "wget: %v\n", err)
			return 1
		}
		defer f.Close()
		w = f
	}
	if _, err := io.Copy(w, resp.Body); err != nil {
		fmt.Fprintf(os.Stderr, "wget: %v\n", err)
		return 1
	}
	return 0
}

func wgetSeconds(s string, def time.Duration) time.Duration {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return def
	}
	return time.Duration(n) * time.Second
}

// wgetPath returns a PATH value whose first entry holds a "wget" that is this
// test binary, so the installer's shell functions fetch the same way on every
// host, whether or not it has a wget of its own.
func wgetPath(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("test binary path: %v", err)
	}
	dir := t.TempDir()
	if err := os.Symlink(exe, filepath.Join(dir, "wget")); err != nil {
		t.Fatalf("wget link: %v", err)
	}
	return dir + string(os.PathListSeparator) + os.Getenv("PATH")
}
