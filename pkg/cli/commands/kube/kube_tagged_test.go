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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// helperEnv makes the test binary act as the reader plugin.
const helperEnv = "KUBE_READER_TEST_HELPER"

func TestMain(m *testing.M) {
	switch os.Getenv(helperEnv) {
	case "":
		os.Exit(m.Run())
	case "fail":
		fmt.Fprintln(os.Stderr, "forbidden: the kubeconfig may not list pods")
		os.Exit(3)
	default:
		// Echo the command line back as an object, then a List of two.
		fmt.Printf("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: args, namespace: test}\ndata: {args: %q}\n---\n",
			strings.Join(os.Args[1:], " "))
		fmt.Print(`{"apiVersion":"v1","kind":"PodList","items":[` +
			`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a","namespace":"ns"}},` +
			`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"b","namespace":"ns"}}]}` + "\n")
		// A custom AllowList holding Allow objects, next to a CRD that
		// declares AllowList a listKind: the reader emits resources one
		// by one, so it is an object of its own (#3386).
		fmt.Print("---\n" + `{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"allows.example.com"},` +
			`"spec":{"group":"example.com","names":{"kind":"Allow","listKind":"AllowList"},"versions":[{"name":"v1"}]}}` + "\n---\n" +
			`{"apiVersion":"example.com/v1","kind":"AllowList","metadata":{"name":"allow","namespace":"ns"},` +
			`"items":[{"apiVersion":"example.com/v1","kind":"Allow","metadata":{"name":"x"}}]}` + "\n")
		os.Exit(0)
	}
}

// selfReader returns the test binary as an executable reader plugin.
func selfReader(t *testing.T, mode string) string {
	t.Helper()
	t.Setenv(helperEnv, mode)
	return os.Args[0]
}

const deployYAML = `# Source: chart/templates/deploy.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
spec:
  replicas: 2
---
---
apiVersion: v1
kind: Service
metadata:
  name: web
`

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func ids(objs []Object) string {
	var s []string
	for _, o := range objs {
		s = append(s, fmt.Sprintf("%s/%s/%s/%s@%s#%d", o.APIVersion, o.Kind, o.Namespace, o.Name, filepath.Base(o.Source), o.Doc))
	}
	return strings.Join(s, " ")
}

func TestReadStreamRenderedChart(t *testing.T) {
	objs, err := ReadStream("out.yaml", strings.NewReader(deployYAML))
	if err != nil {
		t.Fatal(err)
	}
	want := "apps/v1/Deployment/shop/web@out.yaml#1 v1/Service//web@out.yaml#3"
	if got := ids(objs); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	spec := objs[0].Fields["spec"].(map[string]any)
	if spec["replicas"] != 2 {
		t.Fatalf("fields not kept: %v", objs[0].Fields)
	}
}

func TestReadStreamRefusesNonObject(t *testing.T) {
	_, err := ReadStream("bad.yaml", strings.NewReader("apiVersion: v1\nkind: A\n---\nfoo: bar\n"))
	var me *ManifestError
	if !errors.As(err, &me) || me.Source != "bad.yaml" || me.Doc != 2 {
		t.Fatalf("got %v, want a ManifestError for bad.yaml document 2", err)
	}
	if _, err := ReadStream("bad.yaml", strings.NewReader("a: [")); !errors.As(err, &me) {
		t.Fatalf("malformed YAML: got %v, want a ManifestError", err)
	}
}

func TestReadPathsDirFileAndStdin(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "b/svc.yml", "apiVersion: v1\nkind: Service\nmetadata: {name: s}\n")
	writeFile(t, dir, "a.json", `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"}}`)
	writeFile(t, dir, "notes.txt", "not a manifest")
	single := writeFile(t, t.TempDir(), "deploy.yaml", deployYAML)
	objs, err := ReadPaths([]string{dir, single, "-"}, strings.NewReader("apiVersion: v1\nkind: Secret\nmetadata: {name: x}\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := "v1/ConfigMap//c@a.json#1 v1/Service//s@svc.yml#1 apps/v1/Deployment/shop/web@deploy.yaml#1 v1/Service//web@deploy.yaml#3 v1/Secret//x@-#1"
	if got := ids(objs); got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	if _, err := ReadPaths([]string{filepath.Join(dir, "missing")}, nil); err == nil {
		t.Fatal("missing path: no error")
	}
}

func TestFindReaderOrder(t *testing.T) {
	dir := t.TempDir()
	exe := writeFile(t, dir, ReaderName, "#!/bin/sh\n")
	if err := os.Chmod(exe, 0o755); err != nil {
		t.Fatal(err)
	}
	other := writeFile(t, t.TempDir(), "r", "#!/bin/sh\n")
	if err := os.Chmod(other, 0o755); err != nil {
		t.Fatal(err)
	}
	oldExe, oldLook := executable, lookPath
	t.Cleanup(func() { executable, lookPath = oldExe, oldLook })
	executable = func() (string, error) { return filepath.Join(dir, "platformctl"), nil }
	lookPath = func(string) (string, error) { return "", errors.New("not on PATH") }

	t.Setenv(ReaderEnv, "")
	if p, err := FindReader(""); err != nil || p != exe {
		t.Fatalf("beside platformctl: got %q, %v", p, err)
	}
	t.Setenv(ReaderEnv, other)
	if p, err := FindReader(""); err != nil || p != other {
		t.Fatalf("env: got %q, %v", p, err)
	}
	if p, err := FindReader(exe); err != nil || p != exe {
		t.Fatalf("explicit: got %q, %v", p, err)
	}
	if _, err := FindReader(filepath.Join(dir, "nope")); !errors.Is(err, ErrReaderNotFound) {
		t.Fatalf("explicit missing: got %v", err)
	}
	t.Setenv(ReaderEnv, "")
	executable = func() (string, error) { return filepath.Join(t.TempDir(), "platformctl"), nil }
	if _, err := FindReader(""); !errors.Is(err, ErrReaderNotFound) {
		t.Fatalf("nowhere: got %v", err)
	}
}

// A live cluster is read by running the plugin; its output is manifests.
func TestReadClusterRunsPlugin(t *testing.T) {
	path := selfReader(t, "ok")
	objs, err := ReadCluster(t.Context(), path, ClusterSource{Kubeconfig: "/k/ro.yaml", Context: "prod", Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ids(objs), "v1/ConfigMap/test/args@cluster#1 v1/Pod/ns/a@cluster#2 v1/Pod/ns/b@cluster#2 "+
		"apiextensions.k8s.io/v1/CustomResourceDefinition//allows.example.com@cluster#3 example.com/v1/AllowList/ns/allow@cluster#4"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	args := objs[0].Fields["data"].(map[string]any)["args"]
	if args != "read --kubeconfig /k/ro.yaml --context prod --namespace shop" {
		t.Fatalf("plugin command line = %q", args)
	}
}

func TestReadClusterPluginFailure(t *testing.T) {
	path := selfReader(t, "fail")
	_, err := ReadCluster(t.Context(), path, ClusterSource{Kubeconfig: "k"})
	var re *ReaderError
	if !errors.As(err, &re) || !strings.Contains(re.Error(), "forbidden") {
		t.Fatalf("got %v, want a ReaderError carrying the plugin's stderr", err)
	}
}

// The verbs read their input, then hand it to the row's engine.
func TestVerbsReadThenEngine(t *testing.T) {
	if err := run("assess"); !errors.Is(err, ErrNoInput) {
		t.Fatalf("assess with no input: got %v", err)
	}
	if err := run("import", "/no/such/file.yaml"); err == nil {
		t.Fatal("import of a missing file: no error")
	}
	var ns *NotShippedError
	if err := run("assess", writeFile(t, t.TempDir(), "d.yaml", deployYAML)); err != nil {
		t.Fatalf("assess: %v", err)
	}
	if err := run("cluster", "create"); err == nil {
		t.Fatal("cluster create without a name: no error")
	}
	if err := run("cluster", "delete", "c1"); !errors.As(err, &ns) || ns.Row != "kubernetes-cluster" {
		t.Fatalf("cluster delete: got %v", err)
	}

	var got []Object
	old := importEngine
	t.Cleanup(func() { importEngine = old })
	importEngine = func(_ *cobra.Command, objs []Object) error { got = objs; return nil }
	reader := selfReader(t, "ok")
	file := writeFile(t, t.TempDir(), "d.yaml", deployYAML)
	if err := run("import", file, "--kubeconfig", "/k", "--reader", reader); err != nil {
		t.Fatal(err)
	}
	if len(got) != 7 || got[0].Kind != "Deployment" || got[2].Source != "cluster" {
		t.Fatalf("import engine got %s", ids(got))
	}
}
