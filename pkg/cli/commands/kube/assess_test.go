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
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/pkg/kubemap"
)

var update = flag.Bool("update", false, "rewrite the assess report golden files")

const goldenInput = "testdata/assess/manifests.yaml"

// runAssess runs `kube assess` under a root that carries platformctl's
// --output and --no-color persistent flags, and returns what it printed.
func runAssess(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := &cobra.Command{Use: "platformctl", SilenceErrors: true, SilenceUsage: true}
	root.PersistentFlags().StringP("output", "o", "table", "output format")
	root.PersistentFlags().Bool("no-color", false, "no color")
	root.AddCommand(NewCommand())
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&bytes.Buffer{})
	root.SetArgs(append([]string{"kube", "assess", "--no-color"}, args...))
	err := root.Execute()
	return out.String(), err
}

// limitWriter accepts n bytes, then fails every write, as a full filesystem
// does.
type limitWriter struct{ n int }

func (w *limitWriter) Write(b []byte) (int, error) {
	if len(b) > w.n {
		k := w.n
		w.n = 0
		return k, errors.New("no space left on device")
	}
	w.n -= len(b)
	return len(b), nil
}

// A table that cannot be written, or a summary line that cannot, fails
// assess: a truncated report never exits zero.
func TestAssess_TableWriteErrorFails(t *testing.T) {
	objs, err := ReadPaths([]string{goldenInput}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep := buildReport(objs)
	var full bytes.Buffer
	if err := printReport(cli.NewPrinterWithWriter(cli.OutputFormatTable, true, &full), &full, cli.OutputFormatTable, rep); err != nil {
		t.Fatal(err)
	}
	summary := full.Len() - strings.LastIndex(strings.TrimSuffix(full.String(), "\n"), "\n") - 1
	for _, limit := range []int{0, 10, full.Len() - summary, full.Len() - 1} {
		w := &limitWriter{n: limit}
		p := cli.NewPrinterWithWriter(cli.OutputFormatTable, true, w)
		if err := printReport(p, w, cli.OutputFormatTable, rep); err == nil {
			t.Errorf("writer full after %d of %d bytes: no error", limit, full.Len())
		}
	}

	root := &cobra.Command{Use: "platformctl", SilenceErrors: true, SilenceUsage: true}
	root.PersistentFlags().StringP("output", "o", "table", "output format")
	root.PersistentFlags().Bool("no-color", false, "no color")
	root.AddCommand(NewCommand())
	root.SetOut(&limitWriter{n: 0})
	root.SetErr(&bytes.Buffer{})
	root.SetArgs([]string{"kube", "assess", "--no-color", goldenInput})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "print the report") {
		t.Errorf("assess to a full writer: %v", err)
	}
}

// Control characters from a manifest are escaped in the table, so they
// cannot move the cursor, recolor or reorder the findings; JSON keeps the
// original strings.
func TestAssess_TableEscapesControlCharacters(t *testing.T) {
	in := writeFile(t, t.TempDir(), "ctl.yaml", "apiVersion: v1\nkind: ConfigMap\n"+
		"metadata: {name: \"a\\e[2Jb\\tc\\u202ed\"}\n\"fro\\nb\": 1\n")
	out, err := runAssess(t, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\x1b", "\u202e", "fro\nb"} {
		if strings.Contains(out, bad) {
			t.Errorf("table carries %q verbatim:\n%s", bad, out)
		}
	}
	for _, want := range []string{`a\x1b[2Jb\x09c\u202ed`, `fro\x0ab`} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks the escaped %s:\n%s", want, out)
		}
	}
	js, err := runAssess(t, "-o", "json", in)
	if err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal([]byte(js), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Objects) != 1 || rep.Objects[0].Name != "a\x1b[2Jb\tc\u202ed" {
		t.Errorf("JSON name %+v; want the original string", rep.Objects)
	}
}

// assessReport runs assess with JSON output and decodes the report.
func assessReport(t *testing.T, args ...string) Report {
	t.Helper()
	out, err := runAssess(t, append([]string{"-o", "json"}, args...)...)
	if err != nil {
		t.Fatalf("assess: %v", err)
	}
	var rep Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode the report: %v\n%s", err, out)
	}
	return rep
}

func byName(t *testing.T, rep Report, kind, name string) ObjectResult {
	t.Helper()
	for _, o := range rep.Objects {
		if o.Kind == kind && o.Name == name {
			return o
		}
	}
	t.Fatalf("no %s %s in the report", kind, name)
	return ObjectResult{}
}

func finding(o ObjectResult, path string) (Finding, bool) {
	for _, f := range o.Findings {
		if f.Path == path {
			return f, true
		}
	}
	return Finding{}, false
}

func TestAssess_EachClass(t *testing.T) {
	rep := assessReport(t, goldenInput)
	if rep.Version != reportVersion {
		t.Fatalf("version %q, want %q", rep.Version, reportVersion)
	}
	for _, c := range []struct{ kind, name, class string }{
		{"Deployment", "web", "native"},
		{"Role", "reader", "api-front"},
		{"Widget", "w1", "api-front"},
		{"DaemonSet", "agent", "full-kubernetes"},
		{"Ingress", "legacy", "unsupported"},
	} {
		if got := byName(t, rep, c.kind, c.name).Class; got != c.class {
			t.Errorf("%s %s: class %q, want %q", c.kind, c.name, got, c.class)
		}
	}
	want := Summary{Native: 2, APIFront: 2, FullKubernetes: 1, Unsupported: 1}
	if rep.Summary != want {
		t.Errorf("summary %+v, want %+v", rep.Summary, want)
	}
}

// Every object names a field and a reason, and its class is the worst class
// of its findings; the deciding field of a non-native object is named.
func TestAssess_NamesFieldAndReason(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, dir, "ds.yaml", `apiVersion: apps/v1
kind: DaemonSet
metadata: {name: agent, namespace: shop}
spec:
  selector: {matchLabels: {app: agent}}
  template:
    metadata: {labels: {app: agent}}
    spec:
      hostNetwork: true
      bogusField: 1
      containers: [{name: agent, image: agent:1}]
`)
	rep := assessReport(t, file, goldenInput)
	for _, o := range rep.Objects {
		if len(o.Findings) == 0 {
			t.Errorf("%s %s: no finding", o.Kind, o.Name)
			continue
		}
		worst := "native"
		for _, f := range o.Findings {
			if f.Path == "" || f.Reason == "" {
				t.Errorf("%s %s: finding without a field or a reason: %+v", o.Kind, o.Name, f)
			}
			fc, err := kubemap.ParseClass(f.Class)
			if err != nil {
				t.Fatal(err)
			}
			if wc, _ := kubemap.ParseClass(worst); fc > wc {
				worst = f.Class
			}
		}
		if o.Class != worst {
			t.Errorf("%s %s: class %q, worst finding %q", o.Kind, o.Name, o.Class, worst)
		}
	}
	ds := byName(t, rep, "DaemonSet", "agent")
	for _, path := range []string{"spec.template.spec.hostNetwork", "spec.template.spec.bogusField"} {
		f, ok := finding(ds, path)
		if !ok || f.Class != "full-kubernetes" || f.Reason == "" {
			t.Errorf("DaemonSet: %s: got %+v (found %v), want a full-kubernetes finding with a reason", path, f, ok)
		}
	}
	web := byName(t, rep, "Deployment", "web")
	if f, ok := finding(web, "spec.template.spec.imagePullSecrets"); !ok || f.Note == "" || f.Class != "native" {
		t.Errorf("Deployment: imagePullSecrets: got %+v, want a native finding with a note", f)
	}
}

func TestAssess_ListFlattened(t *testing.T) {
	rep := assessReport(t, goldenInput)
	cm := byName(t, rep, "ConfigMap", "settings")
	if cm.Class != "native" || cm.Doc != 5 || cm.Source != goldenInput {
		t.Errorf("ConfigMap from the List: %+v", cm)
	}
	byName(t, rep, "Widget", "w1")
	for _, o := range rep.Objects {
		if o.Kind == "List" {
			t.Error("the List itself is listed")
		}
	}
}

// A List inside a List is flattened too: its members are classified with
// the outer document's source and number, so an unsupported member fails
// --fail-on unsupported.
func TestAssess_NestedListFlattened(t *testing.T) {
	in := writeFile(t, t.TempDir(), "nested.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: first}\n---\n"+
		"apiVersion: v1\nkind: List\nitems:\n"+
		"  - apiVersion: v1\n    kind: List\n    items:\n"+
		"      - {apiVersion: policy/v1beta1, kind: PodSecurityPolicy, metadata: {name: psp}}\n"+
		"      - {apiVersion: v1, kind: ConfigMap, metadata: {name: inner}}\n")
	rep := assessReport(t, in)
	psp := byName(t, rep, "PodSecurityPolicy", "psp")
	if psp.Class != "unsupported" || psp.Doc != 2 || psp.Source != in {
		t.Errorf("nested List member: %+v", psp)
	}
	byName(t, rep, "ConfigMap", "inner")
	for _, o := range rep.Objects {
		if o.Kind == "List" {
			t.Error("a List itself is listed")
		}
	}
	var fe *FailOnError
	if _, err := runAssess(t, "--fail-on", "unsupported", in); !errors.As(err, &fe) || fe.Objects != 1 {
		t.Errorf("--fail-on unsupported over a nested List: %v", err)
	}
}

// A custom resource whose kind ends in List, with its own items field, is an
// object inside a List, not a list envelope: it is classified whether its
// items are empty or scalars. A typed list with list metadata is expanded.
func TestAssess_ListKindCustomResourceIsObject(t *testing.T) {
	in := writeFile(t, t.TempDir(), "allow.yaml", "apiVersion: v1\nkind: List\nitems:\n"+
		"  - {apiVersion: example.com/v1, kind: AllowList, metadata: {name: empty, namespace: shop}, items: []}\n"+
		"  - {apiVersion: example.com/v1, kind: AllowList, metadata: {name: scalars, namespace: shop}, items: [1, two]}\n"+
		"  - {apiVersion: example.com/v1, kind: AllowList, metadata: {name: objects, namespace: shop}, items: [{host: a}]}\n"+
		"  - apiVersion: v1\n    kind: ConfigMapList\n    metadata: {resourceVersion: \"7\"}\n"+
		"    items: [{apiVersion: v1, kind: ConfigMap, metadata: {name: typed}}]\n")
	rep := assessReport(t, in)
	for _, name := range []string{"empty", "scalars", "objects"} {
		if o := byName(t, rep, "AllowList", name); o.Class == "" || len(o.Findings) == 0 {
			t.Errorf("AllowList %s is not classified: %+v", name, o)
		}
	}
	byName(t, rep, "ConfigMap", "typed")
	if len(rep.Objects) != 4 {
		t.Errorf("listed %d objects, want 3 AllowLists and the ConfigMap: %+v", len(rep.Objects), rep.Objects)
	}
}

// A custom resource whose kind ends in List is an object, not a List
// envelope: inside a List, or on its own, with an empty or absent items
// array, it is listed, classified and counted by --fail-on.
func TestAssess_CustomListKindIsAnObject(t *testing.T) {
	in := writeFile(t, t.TempDir(), "allow.yaml", "apiVersion: v1\nkind: List\nitems:\n"+
		"  - {apiVersion: example.com/v1, kind: AllowList, metadata: {name: inner}, items: []}\n"+
		"  - {apiVersion: apps/v1, kind: DeploymentList, items: [{apiVersion: v1, kind: ConfigMap, metadata: {name: typed}}]}\n"+
		"---\napiVersion: example.com/v1\nkind: AllowList\nmetadata: {name: top}\nitems: [a, b]\n")
	rep := assessReport(t, in)
	for _, name := range []string{"inner", "top"} {
		o := byName(t, rep, "AllowList", name)
		if o.Class == "" || len(o.Findings) == 0 {
			t.Errorf("AllowList %s is not classified: %+v", name, o)
		}
	}
	byName(t, rep, "ConfigMap", "typed")
	if len(rep.Objects) != 3 {
		t.Errorf("listed %d objects, want both AllowLists and the typed list's ConfigMap: %+v", len(rep.Objects), rep.Objects)
	}
	var fe *FailOnError
	if _, err := runAssess(t, "--fail-on", "native", in); !errors.As(err, &fe) || fe.Objects != 3 {
		t.Errorf("--fail-on native over the AllowLists: %v", err)
	}
}

// List detection is by exact API identity, not by group suffix: a custom
// AllowList of a .k8s.io group with empty items is an object, and a custom
// resource's typed list (cert-manager.io/v1 IssuerList) is flattened into
// its members by the listKind its CustomResourceDefinition declares for that
// version, in another file of the set too; at a version it does not declare
// it is an object.
func TestAssess_ListByAPIIdentity(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "crd.yaml", "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: issuers.cert-manager.io}\n"+
		"spec: {group: cert-manager.io, names: {kind: Issuer, listKind: IssuerList}, versions: [{name: v1}]}\n")
	writeFile(t, dir, "lists.yaml",
		"apiVersion: policy.example.k8s.io/v1\nkind: AllowList\nmetadata: {name: k8s-allow}\nitems: []\n"+
			"---\napiVersion: cert-manager.io/v1\nkind: IssuerList\nitems:\n"+
			"  - {apiVersion: cert-manager.io/v1, kind: Issuer, metadata: {name: one}, spec: {selfSigned: {}}}\n"+
			"  - {apiVersion: cert-manager.io/v1, kind: Issuer, metadata: {name: two}, spec: {selfSigned: {}}}\n"+
			// A version the CRD does not declare: an ordinary custom resource.
			"---\napiVersion: cert-manager.io/v1alpha2\nkind: IssuerList\nmetadata: {name: odd}\nitems: [{apiVersion: v1, kind: ConfigMap, metadata: {name: c}}]\n"+
			// A built-in typed list by its identity, items of any kind.
			"---\napiVersion: v1\nkind: NodeList\nitems: [{apiVersion: v1, kind: ConfigMap, metadata: {name: listed}}]\n")
	in := dir
	rep := assessReport(t, in)
	if o := byName(t, rep, "AllowList", "k8s-allow"); o.Class == "" || len(o.Findings) == 0 {
		t.Errorf("AllowList of a .k8s.io group is not classified: %+v", o)
	}
	for _, name := range []string{"one", "two"} {
		if o := byName(t, rep, "Issuer", name); o.Class == "" || len(o.Findings) == 0 {
			t.Errorf("Issuer %s of an IssuerList is not classified: %+v", name, o)
		}
	}
	byName(t, rep, "IssuerList", "odd")
	byName(t, rep, "ConfigMap", "listed")
	byName(t, rep, "CustomResourceDefinition", "issuers.cert-manager.io")
	if len(rep.Objects) != 6 {
		t.Errorf("listed %d objects, want 6: %+v", len(rep.Objects), rep.Objects)
	}
	var fe *FailOnError
	if _, err := runAssess(t, "--fail-on", "native", in); !errors.As(err, &fe) || fe.Objects != 6 {
		t.Errorf("--fail-on native over the lists: %v", err)
	}
}

// A named custom resource whose items are objects of its own apiVersion and
// a kind its own minus List (an AllowList of Allows) is the resource it is,
// not a List: without a CustomResourceDefinition declaring that listKind it
// is listed and classified, and its items are not (#3386).
func TestAssess_CustomListOfItsMembersIsAnObject(t *testing.T) {
	in := writeFile(t, t.TempDir(), "allow.yaml",
		"apiVersion: example.com/v1\nkind: AllowList\nmetadata: {name: allow, namespace: ns}\n"+
			"items:\n  - {apiVersion: example.com/v1, kind: Allow, metadata: {name: a}}\n"+
			"  - {apiVersion: example.com/v1, kind: Allow, metadata: {name: b}}\n")
	rep := assessReport(t, in)
	if o := byName(t, rep, "AllowList", "allow"); o.Class == "" || len(o.Findings) == 0 {
		t.Errorf("AllowList is not classified: %+v", o)
	}
	if len(rep.Objects) != 1 {
		t.Errorf("listed %d objects, want the AllowList alone: %+v", len(rep.Objects), rep.Objects)
	}
}

// An integer token beyond int64 is read exactly, not as the float64 it rounds
// to: runAsUser -9223372036854775809 (which rounds to the int64 minimum) and
// 18446744073709551616 make the Pod unsupported, in YAML and in JSON, while
// the minimum itself and a quoted token keep their meaning (#3386).
func TestAssess_IntegerBeyondInt64IsExact(t *testing.T) {
	pod := func(name, user string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + "}\nspec:\n  containers: [{name: c, image: i}]\n  securityContext: {runAsUser: " + user + "}\n"
	}
	in := writeFile(t, t.TempDir(), "pods.yaml", pod("below", "-9223372036854775809")+"---\n"+
		pod("above", "18446744073709551616")+"---\n"+pod("underscored", "-9_223_372_036_854_775_809")+"---\n"+
		`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"json"},"spec":{"containers":[{"name":"c","image":"i"}],"securityContext":{"runAsUser":-9223372036854775809}}}`+"\n---\n"+
		pod("minimum", "-9223372036854775808"))
	rep := assessReport(t, in)
	for _, name := range []string{"below", "above", "underscored", "json"} {
		if o := byName(t, rep, "Pod", name); o.Class != "unsupported" {
			t.Errorf("Pod %s: class %s, want unsupported: %+v", name, o.Class, o)
		}
	}
	if o := byName(t, rep, "Pod", "minimum"); o.Class == "unsupported" {
		t.Errorf("Pod minimum: the int64 minimum is reported: %+v", o)
	}
	objs, err := ReadStream("q.yaml", strings.NewReader("apiVersion: v1\nkind: X\nmetadata: {name: q}\na: \"-9223372036854775809\"\nb: -9223372036854775809\nc: [99999999999999999999]\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := objs[0].Fields
	if f["a"] != "-9223372036854775809" || f["b"] != json.Number("-9223372036854775809") || f["c"].([]any)[0] != json.Number("99999999999999999999") {
		t.Errorf("tokens: a %#v, b %#v, c %#v", f["a"], f["b"], f["c"])
	}
	// No string is reserved: a ConfigMap value that looks like an internal
	// token decodes as itself, beside a rewritten integer (#3400).
	objs, err = ReadStream("m.yaml", strings.NewReader("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: m}\ndata: {a: \"\\0kube-int:1\", b: \"\\0kube-int:0\"}\nn: 99999999999999999999\n"))
	if err != nil {
		t.Fatalf("a string that looks like an internal token: %v", err)
	}
	data := objs[0].Fields["data"].(map[string]any)
	if data["a"] != "\x00kube-int:1" || data["b"] != "\x00kube-int:0" || objs[0].Fields["n"] != json.Number("99999999999999999999") {
		t.Errorf("data %#v, n %#v", data, objs[0].Fields["n"])
	}
}

// An empty typed list Kubernetes serves is an export of nothing, for kinds
// outside the assessment's table too (networking.k8s.io/v1 ServiceCIDRList,
// a removed extensions/v1beta1 IngressList): it yields no object and fails
// no --fail-on. The catalog is by version: a DeploymentList of an apps
// version Kubernetes never served is an object (#3386).
func TestAssess_EmptyBuiltinListsYieldNothing(t *testing.T) {
	in := writeFile(t, t.TempDir(), "empty.yaml",
		"apiVersion: networking.k8s.io/v1\nkind: ServiceCIDRList\nitems: []\n"+
			"---\napiVersion: extensions/v1beta1\nkind: IngressList\nitems: []\n"+
			"---\napiVersion: resource.k8s.io/v1beta1\nkind: DeviceClassList\nitems: []\n"+
			"---\napiVersion: v1\nkind: ComponentStatusList\nitems: []\n")
	rep := assessReport(t, in)
	if len(rep.Objects) != 0 {
		t.Errorf("empty built-in lists yielded objects: %+v", rep.Objects)
	}
	if _, err := runAssess(t, "--fail-on", "full-kubernetes", in); err != nil {
		t.Errorf("--fail-on full-kubernetes over empty lists: %v", err)
	}
	odd := writeFile(t, t.TempDir(), "odd.yaml", "apiVersion: apps/v9\nkind: DeploymentList\nmetadata: {name: odd}\nitems: []\n")
	byName(t, assessReport(t, odd), "DeploymentList", "odd")
	if !builtinList("networking.k8s.io/v1", "ServiceCIDRList") || builtinList("networking.k8s.io/v1", "ServiceCIDR") || builtinList("apps/v9", "DeploymentList") {
		t.Error("builtinList is not exact by apiVersion and kind")
	}
}

// A raw LIST response omits apiVersion and kind on its members: a member of
// a typed list takes the list's apiVersion and the member kind the catalog
// or the declaring CustomResourceDefinition names, while a member of the
// generic v1 List still names its own (#3400).
func TestReadStream_TypedListMembersTakeTheListIdentity(t *testing.T) {
	objs, err := ReadStream("l.yaml", strings.NewReader(
		"apiVersion: networking.k8s.io/v1\nkind: ServiceCIDRList\nitems:\n- metadata: {name: cidr}\n  spec: {cidrs: [198.18.0.0/16]}\n"+
			"---\napiVersion: apps/v1\nkind: DeploymentList\nitems:\n- metadata: {name: web, namespace: shop}\n"+
			"---\napiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: widgets.example.com}\n"+
			"spec: {group: example.com, names: {kind: Widget, listKind: WidgetCollection}, versions: [{name: v1}]}\n"+
			"---\napiVersion: example.com/v1\nkind: WidgetCollection\nitems:\n- metadata: {name: w}\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, o := range objs {
		got[o.Name] = o.APIVersion + " " + o.Kind
		if o.Fields["kind"] != o.Kind || o.Fields["apiVersion"] != o.APIVersion {
			t.Errorf("%s: fields carry %v %v", o.Name, o.Fields["apiVersion"], o.Fields["kind"])
		}
	}
	want := map[string]string{
		"cidr":                "networking.k8s.io/v1 ServiceCIDR",
		"web":                 "apps/v1 Deployment",
		"widgets.example.com": "apiextensions.k8s.io/v1 CustomResourceDefinition",
		"w":                   "example.com/v1 Widget",
	}
	if len(got) != len(want) {
		t.Fatalf("objects %v, want %v", got, want)
	}
	for name, id := range want {
		if got[name] != id {
			t.Errorf("%s: %q, want %q", name, got[name], id)
		}
	}
	if _, err := ReadStream("g.yaml", strings.NewReader("apiVersion: v1\nkind: List\nitems:\n- metadata: {name: x}\n")); err == nil {
		t.Error("a generic v1 List member without apiVersion and kind is accepted")
	}
}

// A List nested past the bound is refused, and the text names the bound as an
// error string: in lower case, after the source and the document.
func TestReadStream_ListsNestedTooDeep(t *testing.T) {
	nested := func(depth int) string {
		return strings.Repeat(`{"apiVersion":"v1","kind":"List","items":[`, depth) +
			`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}` + strings.Repeat("]}", depth)
	}
	objs, err := ReadStream("l.yaml", strings.NewReader(nested(maxListDepth)))
	if err != nil || len(objs) != 1 {
		t.Fatalf("at the bound: %d objects, %v", len(objs), err)
	}
	_, err = ReadStream("l.yaml", strings.NewReader(nested(maxListDepth+1)))
	if want := "l.yaml: document 1: lists nest deeper than 32"; err == nil || err.Error() != want {
		t.Errorf("past the bound: %v, want %s", err, want)
	}
}

// The catalog carries the stable and historical list identities upstream
// registers, among them admissionregistration.k8s.io/v1 MutatingAdmissionPolicy
// lists (Kubernetes 1.36) and the removed auditregistration.k8s.io/v1alpha1
// AuditSinkList: an empty export of each yields nothing (#3400).
func TestAssess_CatalogCarriesStableAndHistoricalLists(t *testing.T) {
	ids := [][2]string{
		{"admissionregistration.k8s.io/v1", "MutatingAdmissionPolicyList"},
		{"admissionregistration.k8s.io/v1", "MutatingAdmissionPolicyBindingList"},
		{"auditregistration.k8s.io/v1alpha1", "AuditSinkList"},
		{"apps/v1alpha1", "PetSetList"},
		{"batch/v2alpha1", "ScheduledJobList"},
		{"certificates.k8s.io/v1beta1", "PodCertificateRequestList"},
		{"extensions/v1beta1", "ThirdPartyResourceList"},
		{"policy/v1alpha1", "PodDisruptionBudgetList"},
		{"resource.k8s.io/v1alpha1", "PodSchedulingList"},
		{"resource.k8s.io/v1alpha1", "ResourceClaimList"},
		{"resource.k8s.io/v1alpha1", "ResourceClaimTemplateList"},
		{"resource.k8s.io/v1alpha1", "ResourceClassList"},
		{"scheduling.k8s.io/v1alpha1", "WorkloadList"},
		{"storagemigration.k8s.io/v1beta1", "StorageVersionMigrationList"},
	}
	var docs []string
	for _, id := range ids {
		if !builtinList(id[0], id[1]) {
			t.Errorf("%s %s is not in the catalog", id[0], id[1])
		}
		docs = append(docs, "apiVersion: "+id[0]+"\nkind: "+id[1]+"\nitems: []\n")
	}
	in := writeFile(t, t.TempDir(), "empty.yaml", strings.Join(docs, "---\n"))
	if rep := assessReport(t, in); len(rep.Objects) != 0 {
		t.Errorf("empty built-in lists yielded objects: %+v", rep.Objects)
	}
	if _, err := runAssess(t, "--fail-on", "full-kubernetes", in); err != nil {
		t.Errorf("--fail-on full-kubernetes over empty lists: %v", err)
	}
	objs, err := ReadStream("m.yaml", strings.NewReader("apiVersion: admissionregistration.k8s.io/v1\nkind: MutatingAdmissionPolicyList\nitems:\n- metadata: {name: p}\n"))
	if err != nil || len(objs) != 1 || objs[0].Kind != "MutatingAdmissionPolicy" {
		t.Errorf("MutatingAdmissionPolicyList members: %+v, %v", objs, err)
	}
}

// TestAssess_PetSetListMembersAreUnsupported proves the members of a
// populated apps/v1alpha1 PetSetList are classified as the removed version
// they are: no supported minor serves apps/v1alpha1, so full Kubernetes does
// not either.
func TestAssess_PetSetListMembersAreUnsupported(t *testing.T) {
	in := writeFile(t, t.TempDir(), "petsets.yaml",
		"apiVersion: apps/v1alpha1\nkind: PetSetList\nitems:\n- metadata: {name: web}\n")
	if o := byName(t, assessReport(t, in), "PetSet", "web"); o.Class != "unsupported" {
		t.Errorf("PetSet from the PetSetList: %+v; want unsupported", o)
	}
}

// TestAssess_DRAv1alpha1ListMembersAreClassified proves a populated
// resource.k8s.io/v1alpha1 ResourceClaimList (the original Dynamic Resource
// Allocation API) is read as its members, each classified as the removed
// version it is, not as one unsupported list object.
func TestAssess_DRAv1alpha1ListMembersAreClassified(t *testing.T) {
	in := writeFile(t, t.TempDir(), "claims.yaml",
		"apiVersion: resource.k8s.io/v1alpha1\nkind: ResourceClaimList\nitems:\n- metadata: {name: gpu}\n- metadata: {name: fpga}\n")
	rep := assessReport(t, in)
	if len(rep.Objects) != 2 {
		t.Fatalf("ResourceClaimList members: %+v; want two ResourceClaims", rep.Objects)
	}
	for _, name := range []string{"gpu", "fpga"} {
		if o := byName(t, rep, "ResourceClaim", name); o.Class != "unsupported" {
			t.Errorf("ResourceClaim %s from the list: %+v; want unsupported", name, o)
		}
	}
}

const ownedYAML = `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop, uid: d-1}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: web:1}]
---
apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: web-5d8
  namespace: shop
  uid: r-1
  ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: web, uid: d-1, controller: true}]
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: web:1}]
---
apiVersion: v1
kind: Pod
metadata:
  name: web-5d8-x
  namespace: shop
  uid: p-1
  ownerReferences: [{apiVersion: apps/v1, kind: ReplicaSet, name: web-5d8, uid: r-1, controller: true}]
spec:
  containers: [{name: web, image: web:1}]
`

func TestAssess_OwnedPodFoldedIntoDeployment(t *testing.T) {
	rep := assessReport(t, writeFile(t, t.TempDir(), "owned.yaml", ownedYAML))
	if len(rep.Objects) != 1 {
		t.Fatalf("listed %d objects, want the Deployment only: %+v", len(rep.Objects), rep.Objects)
	}
	d := rep.Objects[0]
	if d.Kind != "Deployment" || len(d.Owned) != 2 || d.Owned[0].Kind != "ReplicaSet" || d.Owned[1].Kind != "Pod" {
		t.Fatalf("Deployment owns %+v, want its ReplicaSet and Pod", d.Owned)
	}
	if d.Owned[1].Class == "" || len(d.Owned[1].Findings) == 0 {
		t.Errorf("owned Pod is not classified: %+v", d.Owned[1])
	}
	if rep.Summary != (Summary{Native: 1}) {
		t.Errorf("summary %+v counts owned objects", rep.Summary)
	}
}

// An owner of a kind kubemap knows is cluster-scoped has no namespace and
// still folds a namespaced object it controls.
func TestAssess_ClusterScopedOwnerFolds(t *testing.T) {
	in := "apiVersion: v1\nkind: Node\nmetadata: {name: n1, uid: n-1}\n---\n" +
		"apiVersion: v1\nkind: Pod\nmetadata: {name: mirror, namespace: kube-system, uid: p-1, " +
		"ownerReferences: [{kind: Node, name: n1, uid: n-1, controller: true}]}\nspec: {containers: [{name: c, image: c:1}]}\n"
	rep := assessReport(t, writeFile(t, t.TempDir(), "node.yaml", in))
	if len(rep.Objects) != 1 || rep.Objects[0].Kind != "Node" || len(rep.Objects[0].Owned) != 1 {
		t.Fatalf("objects %+v; want the Node owning its Pod", rep.Objects)
	}
}

// Two omitted namespaces do not prove a shared scope: an owner whose kind is
// not known to be cluster-scoped (a ReplicaSet, a custom resource) folds no
// dependent whose namespace is also omitted, and the dependent is counted
// and fails --fail-on on its own; a known cluster-scoped owner still folds a
// dependent with no namespace.
func TestAssess_OmittedNamespacesUnknownScopeDoNotFold(t *testing.T) {
	in := "apiVersion: apps/v1\nkind: ReplicaSet\nmetadata: {name: rs, uid: r-1}\n" +
		"spec: {selector: {matchLabels: {app: a}}, template: {metadata: {labels: {app: a}}, spec: {containers: [{name: c, image: c:1}]}}}\n---\n" +
		"apiVersion: v1\nkind: Pod\nmetadata: {name: p, uid: p-1, " +
		"ownerReferences: [{apiVersion: apps/v1, kind: ReplicaSet, name: rs, uid: r-1, controller: true}]}\n" +
		"spec: {hostNetwork: true, containers: [{name: c, image: c:1}]}\n---\n" +
		"apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w, uid: w-1}\n---\n" +
		"apiVersion: v1\nkind: Pod\nmetadata: {name: q, uid: q-1, " +
		"ownerReferences: [{apiVersion: example.com/v1, kind: Widget, name: w, uid: w-1, controller: true}]}\n" +
		"spec: {hostNetwork: true, containers: [{name: c, image: c:1}]}\n---\n" +
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: cr, uid: c-1}\n---\n" +
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: crb, uid: b-1, " +
		"ownerReferences: [{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, name: cr, uid: c-1, controller: true}]}\n" +
		"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cr}\n"
	file := writeFile(t, t.TempDir(), "omitted.yaml", in)
	rep := assessReport(t, file)
	for _, name := range []string{"p", "q"} {
		if byName(t, rep, "Pod", name).Class != "full-kubernetes" {
			t.Errorf("Pod %s: not listed as full-kubernetes: %+v", name, rep.Objects)
		}
	}
	if cr := byName(t, rep, "ClusterRole", "cr"); len(cr.Owned) != 1 {
		t.Errorf("ClusterRole owns %+v, want its ClusterRoleBinding", cr.Owned)
	}
	var fe *FailOnError
	if _, err := runAssess(t, "--fail-on", "full-kubernetes", file); !errors.As(err, &fe) || fe.Objects != 2 {
		t.Errorf("--fail-on full-kubernetes: %v, want the two Pods counted", err)
	}
}

// Two omitted namespaces do not prove a shared one: a Namespace that names a
// Deployment without a namespace as its controller is listed and counted, as
// a cluster-scoped object cannot have a namespaced owner; so is a Pod under
// such an owner, whose namespace is not proven either.
func TestAssess_OmittedNamespacesDoNotFold(t *testing.T) {
	in := "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, uid: d-1}\n" +
		"spec: {selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: {containers: [{name: c, image: c:1}]}}}\n---\n" +
		"apiVersion: v1\nkind: Namespace\nmetadata: {name: shop, uid: n-1, " +
		"ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: web, uid: d-1, controller: true}]}\n---\n" +
		"apiVersion: v1\nkind: Pod\nmetadata: {name: p, uid: p-1, " +
		"ownerReferences: [{apiVersion: apps/v1, kind: Deployment, name: web, uid: d-1, controller: true}]}\n" +
		"spec: {containers: [{name: c, image: c:1}]}\n"
	rep := assessReport(t, writeFile(t, t.TempDir(), "omitted.yaml", in))
	if len(rep.Objects) != 3 {
		t.Fatalf("listed %d objects, want the Deployment, Namespace and Pod: %+v", len(rep.Objects), rep.Objects)
	}
	for _, o := range rep.Objects {
		if len(o.Owned) != 0 {
			t.Errorf("%s %s owns %d objects", o.Kind, o.Name, len(o.Owned))
		}
	}
	if n := rep.Summary.Native + rep.Summary.APIFront + rep.Summary.FullKubernetes + rep.Summary.Unsupported; n != 3 {
		t.Errorf("summary %+v counts %d objects, want 3", rep.Summary, n)
	}
}

// An object is folded only under an owner that is surely the one that made
// it; otherwise it is listed and counted itself.
func TestAssess_OwnerNotSurelyFoundIsListed(t *testing.T) {
	pod := func(name, ns, refs string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: " + ns +
			", uid: u-" + name + ", ownerReferences: " + refs + "}\nspec: {containers: [{name: c, image: c:1}]}\n---\n"
	}
	in := "apiVersion: apps/v1\nkind: ReplicaSet\nmetadata: {name: rs, namespace: shop, uid: r-1}\n" +
		"spec: {selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: {containers: [{name: c, image: c:1}]}}}\n---\n" +
		pod("not-controller", "shop", "[{kind: ReplicaSet, name: rs, uid: r-1}]") +
		pod("absent-owner", "shop", "[{kind: ReplicaSet, name: gone, uid: r-9, controller: true}]") +
		pod("other-namespace", "dev", "[{kind: ReplicaSet, name: rs, uid: r-1, controller: true}]") +
		pod("wrong-kind", "shop", "[{kind: StatefulSet, name: rs, uid: r-1, controller: true}]") +
		pod("no-uid", "shop", "[{kind: ReplicaSet, name: rs, controller: true}]") +
		pod("loop-a", "shop", "[{kind: Pod, name: loop-b, uid: u-loop-b, controller: true}]") +
		pod("loop-b", "shop", "[{kind: Pod, name: loop-a, uid: u-loop-a, controller: true}]") +
		pod("self", "shop", "[{kind: Pod, name: self, uid: u-self, controller: true}]") +
		// Under a self-reference: the loop keeps it listed too.
		pod("under-self", "shop", "[{kind: Pod, name: self, uid: u-self, controller: true}]") +
		// An owner with its namespace omitted is not proven cluster-scoped:
		// a namespaced ReplicaSet may be in any namespace.
		"apiVersion: apps/v1\nkind: ReplicaSet\nmetadata: {name: rs-nons, uid: r-2}\n" +
		"spec: {selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: {containers: [{name: c, image: c:1}]}}}\n---\n" +
		pod("unscoped-owner", "dev", "[{kind: ReplicaSet, name: rs-nons, uid: r-2, controller: true}]")
	rep := assessReport(t, writeFile(t, t.TempDir(), "pods.yaml", in))
	if len(rep.Objects) != 12 {
		t.Fatalf("listed %d objects, want all 12", len(rep.Objects))
	}
	for _, o := range rep.Objects {
		if len(o.Owned) != 0 {
			t.Errorf("%s %s owns %d objects", o.Kind, o.Name, len(o.Owned))
		}
	}

	// Two objects with one uid: neither is taken for the owner.
	dup := "apiVersion: apps/v1\nkind: ReplicaSet\nmetadata: {name: rs2, namespace: shop, uid: r-1}\n" +
		"spec: {selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: {containers: [{name: c, image: c:1}]}}}\n---\n"
	in = strings.Replace(in, pod("not-controller", "shop", "[{kind: ReplicaSet, name: rs, uid: r-1}]"),
		dup+pod("owned", "shop", "[{kind: ReplicaSet, name: rs, uid: r-1, controller: true}]"), 1)
	rep = assessReport(t, writeFile(t, t.TempDir(), "dup.yaml", in))
	for _, o := range rep.Objects {
		if len(o.Owned) != 0 {
			t.Errorf("duplicate uid: %s %s owns %d objects", o.Kind, o.Name, len(o.Owned))
		}
	}
}

// The reader plugin hands Secrets over as metadata only; such a Secret is
// still classified.
func TestAssess_SecretMetadataOnlyIsClassified(t *testing.T) {
	file := writeFile(t, t.TempDir(), "secret.json",
		`{"apiVersion":"v1","kind":"Secret","type":"Opaque","metadata":{"name":"db","namespace":"shop","uid":"s-1"}}`)
	s := byName(t, assessReport(t, file), "Secret", "db")
	if s.Class != "native" {
		t.Errorf("Secret class %q, want native", s.Class)
	}
	if f, ok := finding(s, "kind"); !ok || f.Reason == "" {
		t.Errorf("Secret: no kind finding with a reason: %+v", s.Findings)
	}
}

func TestAssess_FailOn(t *testing.T) {
	for _, c := range []struct {
		class string
		n     int
	}{
		{"native", 6}, {"api-front", 4}, {"full-kubernetes", 2}, {"unsupported", 1},
	} {
		out, err := runAssess(t, "--fail-on", c.class, goldenInput)
		var fe *FailOnError
		if !errors.As(err, &fe) || fe.Class.String() != c.class || fe.Objects != c.n {
			t.Errorf("--fail-on %s: got %v, want %d object(s)", c.class, err, c.n)
		}
		if !strings.Contains(out, "Deployment shop/web") {
			t.Errorf("--fail-on %s: the report was not printed:\n%s", c.class, out)
		}
	}
	nativeOnly := writeFile(t, t.TempDir(), "cm.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n")
	if _, err := runAssess(t, "--fail-on", "api-front", nativeOnly); err != nil {
		t.Errorf("--fail-on api-front on a native ConfigMap: %v", err)
	}
	if _, err := runAssess(t, goldenInput); err != nil {
		t.Errorf("no --fail-on: %v", err)
	}
	// A bad class is refused before any input is read.
	_, err := runAssess(t, "--fail-on", "bogus", "/no/such/file.yaml")
	if err == nil || !strings.Contains(err.Error(), "--fail-on") || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("--fail-on bogus: got %v", err)
	}
	// An empty threshold, as an unset pipeline variable gives, is refused
	// too: it never disables the gate.
	for _, args := range [][]string{{"--fail-on="}, {"--fail-on", ""}} {
		_, err = runAssess(t, append(args, "/no/such/file.yaml")...)
		if err == nil || !strings.Contains(err.Error(), "--fail-on") || !strings.Contains(err.Error(), "unknown class") {
			t.Errorf("%q: got %v", args, err)
		}
	}
}

func TestAssess_InvalidOutputFormatRefused(t *testing.T) {
	_, err := runAssess(t, "-o", "xml", goldenInput)
	var fe cli.ErrInvalidOutputFormat
	if !errors.As(err, &fe) {
		t.Fatalf("-o xml: got %v, want ErrInvalidOutputFormat", err)
	}
}

func TestAssess_JSONGolden(t *testing.T) {
	out, err := runAssess(t, "-o", "json", goldenInput)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "testdata/assess/report.json", out)
}

func TestAssess_TableGolden(t *testing.T) {
	out, err := runAssess(t, goldenInput)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "testdata/assess/report.txt", out)
}

// golden compares got with the file at path, each line without its trailing
// blanks (the table pads its cells); -update rewrites the file.
func golden(t *testing.T, path, got string) {
	t.Helper()
	got = trimLines(got)
	if *update {
		if err := os.WriteFile(filepath.FromSlash(path), []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(filepath.FromSlash(path))
	if err != nil {
		t.Fatalf("%v (run with -update to write it)", err)
	}
	if got != trimLines(string(want)) {
		t.Errorf("%s differs (run with -update to rewrite it):\ngot:\n%s", path, got)
	}
}

func trimLines(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return strings.Join(lines, "\n")
}
