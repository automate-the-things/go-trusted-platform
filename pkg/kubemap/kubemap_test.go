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

package kubemap

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "rewrite the generated tables in docs/kubernetes-assess/engineering.md")

const (
	architectureDoc = "../../docs/kubernetes/architecture.md"
	engineeringDoc  = "../../docs/kubernetes-assess/engineering.md"
)

func doc(t testing.TB, y string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(y), &m); err != nil {
		t.Fatalf("test document: %v", err)
	}
	return m
}

// tableRows is the first column of every body row of the markdown table that
// follows the line header, up to the first line that is not a table row.
func tableRows(t *testing.T, text, header string) []string {
	t.Helper()
	i := strings.Index(text, header+"\n")
	if i < 0 {
		t.Fatalf("%s: no table %q", architectureDoc, header)
	}
	lines := strings.Split(text[i:], "\n")
	var rows []string
	for _, l := range lines[2:] {
		if !strings.HasPrefix(l, "|") {
			break
		}
		rows = append(rows, strings.TrimSpace(strings.Split(l, "|")[1]))
	}
	if len(rows) == 0 {
		t.Fatalf("%s: table %q has no rows", architectureDoc, header)
	}
	return rows
}

// architectureRows is every row of §7 (the mapping table) and of the §6.3
// table of what the API front does not serve.
func architectureRows(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(architectureDoc)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	return append(tableRows(t, text, "| Kubernetes kind or field | Native concept |"),
		tableRows(t, text, "| Feature | Behaviour |")...)
}

func ruleOfRow(row string) *Rule {
	for _, r := range ruleTable {
		for _, x := range r.Rows {
			if x == row {
				return r
			}
		}
	}
	return nil
}

func TestRules_EveryArchitectureRowHasARule(t *testing.T) {
	seen := map[string]bool{}
	for _, row := range architectureRows(t) {
		if ruleOfRow(row) == nil {
			t.Errorf("architecture row %q has no rule", row)
		}
		seen[row] = true
	}
	for _, r := range ruleTable {
		if r.Concept == "" || len(r.Rows) == 0 {
			t.Errorf("rule %q has no concept or reason", r.Name())
		}
	}
	// Every row has a test case below.
	for _, c := range rowCases {
		delete(seen, c.row)
	}
	for row := range seen {
		t.Errorf("architecture row %q has no case in rowCases", row)
	}
}

const podOf = `apiVersion: v1
kind: Pod
metadata: {name: p}
spec:
  containers: [{name: c, image: i}]
`

func podWith(spec string) string { return podOf + spec }

const deploy = `apiVersion: apps/v1
kind: Deployment
metadata: {name: d}
spec:
  selector: {matchLabels: {app: d}}
  template:
    metadata: {labels: {app: d}}
    spec:
      containers: [{name: c, image: i}]
`

func svc(spec string) string {
	return "apiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec:\n  ports: [{port: 80}]\n" + spec
}

// rowCases is one object per row of the two architecture tables: the row's
// rule must match it, with the row's class.
var rowCases = []struct {
	row  string
	doc  string
	path string
	want Class
}{
	{"Namespace", "apiVersion: v1\nkind: Namespace\nmetadata: {name: n}\n", "kind", Native},
	{"Pod", podOf, "kind", Native},
	{"Pod `containers[]`, sidecars", podOf, "spec.containers", Native},
	{"`initContainers`", podWith("  initContainers: [{name: i, image: i}]\n"), "spec.initContainers", Native},
	{"liveness, readiness and startup probes", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: i, readinessProbe: {httpGet: {port: 80}}}]\n", "spec.containers[c].readinessProbe", Native},
	{"`restartPolicy`", podWith("  restartPolicy: OnFailure\n"), "spec.restartPolicy", Native},
	{"Deployment `replicas`", deploy + "  replicas: 3\n", "spec.replicas", Native},
	{"Deployment `strategy` RollingUpdate (`maxSurge`, `maxUnavailable`)", deploy + "  strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 1}}\n", "spec.strategy.rollingUpdate", Native},
	{"Deployment `strategy` Recreate, blue/green, canary", deploy + "  strategy: {type: Recreate}\n", "spec.strategy.type", Native},
	{"revision history, rollback", deploy + "  revisionHistoryLimit: 5\n", "spec.revisionHistoryLimit", Native},
	{"StatefulSet", "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s}\nspec: {serviceName: s}\n", "kind", Native},
	{"DaemonSet", "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: d}\n", "kind", Native},
	{"DaemonSets", "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: d}\n", "kind", Native},
	{"Job, CronJob", "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: c}\nspec: {schedule: '* * * * *'}\n", "spec.schedule", Native},
	{"HorizontalPodAutoscaler", "apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec: {maxReplicas: 3}\n", "kind", Native},
	{"Metrics API and HorizontalPodAutoscaler", "apiVersion: autoscaling/v1\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\n", "kind", Native},
	{"ConfigMap, `envFrom`, config volume", podWith("  volumes: [{name: v, configMap: {name: m}}]\n"), "spec.volumes[v].configMap", Native},
	{"Secret, secret volume", podWith("  volumes: [{name: v, secret: {secretName: s}}]\n"), "spec.volumes[v].secret", Native},
	{"`resources.requests` and `limits`", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: i, resources: {limits: {cpu: 1}}}]\n", "spec.containers[c].resources", Native},
	{"`nodeSelector`, node affinity", podWith("  nodeSelector: {zone: a}\n"), "spec.nodeSelector", Native},
	{"pod affinity and anti-affinity", podWith("  affinity: {podAntiAffinity: {}}\n"), "spec.affinity.podAntiAffinity", Native},
	{"`topologySpreadConstraints`", podWith("  topologySpreadConstraints: [{maxSkew: 1}]\n"), "spec.topologySpreadConstraints", Native},
	{"taints, tolerations, cordon, drain", podWith("  tolerations: [{key: k}]\n"), "spec.tolerations", Native},
	{"PriorityClass, preemption", "apiVersion: scheduling.k8s.io/v1\nkind: PriorityClass\nmetadata: {name: p}\nvalue: 10\n", "kind", Native},
	{"PriorityClass preemption, user-set taints", podWith("  priorityClassName: high\n"), "spec.priorityClassName", Native},
	{"Service ClusterIP", svc(""), "kind", Native},
	{"headless Service", svc("  clusterIP: None\n"), "spec.clusterIP", Native},
	{"Service LoadBalancer", svc("  type: LoadBalancer\n"), "spec.type", Native},
	{"Service NodePort", svc("  type: NodePort\n"), "spec.type", FullKubernetes},
	{"NodePort", "apiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec:\n  type: LoadBalancer\n  ports: [{name: web, port: 80, nodePort: 30080}]\n", "spec.ports[web].nodePort", FullKubernetes},
	{"Ingress, Gateway API HTTPRoute", "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: r}\nspec: {}\n", "kind", Native},
	{"NetworkPolicy", "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: n}\nspec: {}\n", "kind", Native},
	{"PersistentVolumeClaim, StorageClass", "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: s}\nreclaimPolicy: Delete\n", "kind", Native},
	{"`emptyDir`", podWith("  volumes: [{name: v, emptyDir: {}}]\n"), "spec.volumes[v].emptyDir", Native},
	{"`hostPath`, `hostNetwork`, `hostPID`, `privileged`", podWith("  hostPID: true\n"), "spec.hostPID", FullKubernetes},
	{"`privileged`, `hostPath`, `hostNetwork`, `hostPID`, host ports, added device access", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: i, ports: [{containerPort: 80, hostPort: 80}]}]\n", "spec.containers[c].ports[0].hostPort", FullKubernetes},
	{"ServiceAccount", podWith("  serviceAccountName: sa\n"), "spec.serviceAccountName", Native},
	{"projected service-account token", podWith("  volumes: [{name: t, projected: {sources: [{serviceAccountToken: {path: t}}]}}]\n"), "spec.volumes[t].projected.sources[0].serviceAccountToken", Native},
	{"Role, ClusterRole, bindings", "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: b}\nroleRef: {}\n", "kind", APIFront},
	{"PodDisruptionBudget", "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata: {name: p}\nspec: {minAvailable: 1}\n", "kind", Native},
	{"PodSecurity admission, image policy", podWith("  securityContext: {runAsNonRoot: true}\n"), "spec.securityContext.runAsNonRoot", Native},
	{"CustomResourceDefinition, operators", "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: c}\nspec: {}\n", "kind", APIFront},
	{"RuntimeClass", podWith("  runtimeClassName: kata\n"), "spec.runtimeClassName", Native},
	{"Third-party CNI and CSI drivers, device plugins", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: i, resources: {limits: {nvidia.com/gpu: 1}}}]\n", "spec.containers[c].resources.limits.nvidia.com/gpu", FullKubernetes},
	{"Node-level APIs (node proxy, kubelet configuration, static Pods)", "apiVersion: v1\nkind: Node\nmetadata: {name: n}\nspec: {}\n", "kind", FullKubernetes},
}

func TestRules_EachRow(t *testing.T) {
	for _, c := range rowCases {
		t.Run(c.row, func(t *testing.T) {
			r := ruleOfRow(c.row)
			if r == nil {
				t.Fatalf("no rule for row %q", c.row)
			}
			findings := Walk(doc(t, c.doc))
			var got *Finding
			for i := range findings {
				if findings[i].Path == c.path {
					got = &findings[i]
				}
			}
			if got == nil {
				t.Fatalf("no finding at %s: %+v", c.path, findings)
			}
			if got.Row != r.Name() || got.Class != c.want || got.Reason != r.Concept {
				t.Errorf("finding %+v; want row %q class %s reason %q", *got, r.Name(), c.want, r.Concept)
			}
		})
	}
}

func findingAt(findings []Finding, path string) (Finding, bool) {
	for _, f := range findings {
		if f.Path == path {
			return f, true
		}
	}
	return Finding{}, false
}

func TestWalk_UnknownFieldIsNamed(t *testing.T) {
	d := doc(t, deploy+"  frobnicate: true\n")
	class, findings := Classify(d)
	f, ok := findingAt(findings, "spec.frobnicate")
	if !ok {
		t.Fatalf("unknown field not named: %+v", findings)
	}
	if f.Class == Native || class == Native || f.Row != rUnknownField.Name() {
		t.Errorf("unknown field %+v, object %s: want not native", f, class)
	}

	// An unknown field deep in a Pod template is named with its full path.
	d = doc(t, strings.Replace(deploy, "{name: c, image: i}", "{name: c, image: i, gpuShare: 2}", 1))
	if _, ok := findingAt(Walk(d), "spec.template.spec.containers[c].gpuShare"); !ok {
		t.Errorf("deep unknown field not named: %+v", Walk(d))
	}
}

func TestWalk_UnknownKindIsNotNative(t *testing.T) {
	cases := map[string]Class{
		"apiVersion: apps/v1\nkind: Frobnicator\n":                       FullKubernetes,
		"apiVersion: v1\nkind: Frobnicator\n":                            FullKubernetes,
		"apiVersion: cert-manager.io/v1\nkind: Certificate\n":            APIFront,
		"apiVersion: cluster.x-k8s.io/v1beta1\nkind: Cluster\n":          APIFront,
		"apiVersion: snapshot.storage.k8s.io/v1\nkind: VolumeSnapshot":   APIFront,
		"apiVersion: gateway.networking.k8s.io/v1\nkind: TLSRoute\n":     APIFront,
		"apiVersion: extensions/v1beta1\nkind: Deployment\n":             Unsupported,
		"apiVersion: apps/v1beta2\nkind: Deployment\n":                   Unsupported,
		"apiVersion: autoscaling/v2beta2\nkind: HorizontalPodAutoscaler": Unsupported,
		// Removed versions of kinds the table does not list are unsupported
		// too, not the unlisted built-in kind full Kubernetes serves.
		"apiVersion: policy/v1beta1\nkind: PodSecurityPolicy\n":      Unsupported,
		"apiVersion: events.k8s.io/v1beta1\nkind: Event\n":           Unsupported,
		"apiVersion: v1beta1\nkind: Frobnicator\n":                   Unsupported,
		"apiVersion: extensions/v1beta1\nkind: PodSecurityPolicy\n":  Unsupported,
		"apiVersion: networking.k8s.io/v1beta1\nkind: ServiceCIDR\n": FullKubernetes,
		// Removed groups and removed kinds of live groups, at any version:
		// no supported minor accepts them.
		"apiVersion: settings.k8s.io/v1alpha1\nkind: PodPreset\n":          Unsupported,
		"apiVersion: settings.k8s.io/v1\nkind: PodPreset\n":                Unsupported,
		"apiVersion: auditregistration.k8s.io/v1alpha1\nkind: AuditSink\n": Unsupported,
		"apiVersion: policy/v1\nkind: PodSecurityPolicy\n":                 Unsupported,
		"apiVersion: networking.k8s.io/v1alpha1\nkind: ClusterCIDR\n":      Unsupported,
		"apiVersion: resource.k8s.io/v1alpha2\nkind: ResourceClass\n":      Unsupported,
		"apiVersion: apps/v1alpha1\nkind: PetSet\n":                        Unsupported,
		"kind: Deployment\n": Unsupported,
		"apiVersion: v1\n":   Unsupported,
	}
	for y, want := range cases {
		class, findings := Classify(doc(t, y))
		if class != want || len(findings) != 1 {
			t.Errorf("%q: %s %+v; want %s", y, class, findings, want)
		}
		if want == Unsupported && findings[0].Path != "kind" && findings[0].Row != rUnservedVersion.Name() {
			t.Errorf("%q: %+v; want the unserved apiVersion", y, findings[0])
		}
	}
}

func TestWalk_WorstClassWins(t *testing.T) {
	d := doc(t, podWith("  priorityClassName: high\n  hostNetwork: true\n  dnsConfig: {}\n  os: {name: windows}\n"))
	class, findings := Classify(d)
	if class != Unsupported {
		t.Errorf("class %s; want unsupported", class)
	}
	// Every finding is reported, not only the deciding one.
	want := map[string]Class{
		"kind": Native, "spec.containers": Native, "spec.priorityClassName": Native,
		"spec.hostNetwork": FullKubernetes, "spec.dnsConfig": APIFront, "spec.os.name": Unsupported,
	}
	for p, c := range want {
		f, ok := findingAt(findings, p)
		if !ok || f.Class != c {
			t.Errorf("%s: %+v (found %v); want %s", p, f, ok, c)
		}
	}
	if f, _ := findingAt(findings, "spec.priorityClassName"); f.Note == "" {
		t.Error("a harmless lost effect carries no note")
	}
	if Worst(nil) != Native {
		t.Error("Worst of nothing is not native")
	}
}

func TestWalk_PathNamesTheListElement(t *testing.T) {
	d := doc(t, `apiVersion: apps/v1
kind: DaemonSet
metadata: {name: agent}
spec:
  template:
    spec:
      containers:
        - {name: web, image: w}
        - {name: shell, image: s, securityContext: {privileged: true}}
        - {image: x, securityContext: {capabilities: {add: [NET_ADMIN]}}}
      volumes: [{name: root, hostPath: {path: /}}]
`)
	class, findings := Classify(d)
	if class != FullKubernetes {
		t.Errorf("class %s; want full-kubernetes", class)
	}
	for _, p := range []string{
		"spec.template.spec.containers[shell].securityContext.privileged",
		"spec.template.spec.containers[2].securityContext.capabilities.add",
		"spec.template.spec.volumes[root].hostPath",
	} {
		if f, ok := findingAt(findings, p); !ok || f.Row != rHost.Name() {
			t.Errorf("%s: %+v (found %v)", p, f, ok)
		}
	}
}

// What Kubernetes fills in itself in a live cluster changes nothing, and
// "off" values of host fields are not host access.
// A LoadBalancer Service is native until the workload itself asks for a node
// port. A live object's node ports the API server allocated (no manager owns
// them) are no such request; a manifest's, or an owned one, is.
func TestWalk_LoadBalancerNodePorts(t *testing.T) {
	cases := []struct {
		file string
		want Class
		// reported is the node ports that are findings; the others are
		// the API server's.
		reported []string
	}{
		{"manifest-lb.yaml", Native, nil},
		{"manifest-lb-nodeport.yaml", FullKubernetes, []string{"http"}},
		{"live-lb.json", Native, nil},
		{"live-lb-nodeport.json", FullKubernetes, []string{"http"}},
		// Field ownership reset, then a label update: no manager owns the
		// port element, so its node port may be the workload's.
		{"live-lb-reset.json", FullKubernetes, []string{"http"}},
		// Field ownership reset, then one manager reclaims spec.type and
		// another the port entry, leaving the requested nodePort unowned:
		// split claims do not establish an allocation (#3386).
		{"live-lb-reset-split.json", FullKubernetes, []string{"http"}},
		// A second manager added the https port without a nodePort to the
		// LoadBalancer Service the first manager typed: the first manager's
		// http port is the API server's; the https record is the same as a
		// reset's split claims, so its port stays a finding.
		{"live-lb-second-manager.json", FullKubernetes, []string{"https"}},
		// Field ownership reset, then a partial server-side apply claims
		// the port (port and protocol) but not its node port: owning the
		// port since that apply does not prove the node port allocated.
		{"live-lb-reset-apply.json", FullKubernetes, []string{"http"}},
	}
	for _, c := range cases {
		b, err := os.ReadFile("testdata/services/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if strings.HasSuffix(c.file, ".json") {
			err = json.Unmarshal(b, &m) // as the live reader's stream decodes
		} else {
			err = yaml.Unmarshal(b, &m)
		}
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		class, findings := Classify(m)
		if class != c.want {
			t.Errorf("%s: class %s; want %s: %+v", c.file, class, c.want, findings)
		}
		for _, port := range []string{"http", "https"} {
			f, ok := findingAt(findings, "spec.ports["+port+"].nodePort")
			if slices.Contains(c.reported, port) && (!ok || f.Row != rNodePort.Name()) {
				t.Errorf("%s: %s nodePort finding %+v (found %v)", c.file, port, f, ok)
			}
			if !slices.Contains(c.reported, port) && ok {
				t.Errorf("%s: allocated %s node port reported: %+v", c.file, port, f)
			}
		}
		if f, ok := findingAt(findings, "spec.allocateLoadBalancerNodePorts"); ok {
			t.Errorf("%s: the default allocateLoadBalancerNodePorts reported: %+v", c.file, f)
		}
	}

	// The timestamps compare as instants however the document spells or
	// decodes them: the YAML export of live-lb.json, whose unquoted
	// timestamps yaml.v3 decodes to time.Time, and the JSON export with
	// creationTimestamp written +00:00 give the JSON export's result.
	b, err := os.ReadFile("testdata/services/live-lb.json")
	if err != nil {
		t.Fatal(err)
	}
	spellings := map[string]func() (map[string]any, error){
		"unquoted YAML timestamps": func() (map[string]any, error) {
			var m map[string]any
			y := strings.ReplaceAll(string(b), `"2026-12-01T00:00:00Z"`, `2026-12-01T00:00:00Z`)
			y = strings.ReplaceAll(y, `"2026-12-01T00:00:05Z"`, `2026-12-01T00:00:05Z`)
			err := yaml.Unmarshal([]byte(y), &m)
			return m, err
		},
		"creationTimestamp +00:00": func() (map[string]any, error) {
			var m map[string]any
			js := strings.Replace(string(b), `"creationTimestamp":"2026-12-01T00:00:00Z"`, `"creationTimestamp":"2026-12-01T00:00:00+00:00"`, 1)
			err := json.Unmarshal([]byte(js), &m)
			return m, err
		},
	}
	for name, decode := range spellings {
		m, err := decode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "unquoted YAML timestamps" {
			if _, ok := m["metadata"].(map[string]any)["creationTimestamp"].(time.Time); !ok {
				t.Fatalf("%s: creationTimestamp decoded as %T, not time.Time", name, m["metadata"].(map[string]any)["creationTimestamp"])
			}
		}
		class, findings := Classify(m)
		if class != Native {
			t.Errorf("%s: class %s; want native: %+v", name, class, findings)
		}
		if f, ok := findingAt(findings, "spec.ports[http].nodePort"); ok {
			t.Errorf("%s: allocated http node port reported: %+v", name, f)
		}
	}

	// The health-check node port externalTrafficPolicy Local allocates is the
	// API server's too; an owned one is the workload's.
	live := func(owner string) map[string]any {
		return liveAt(t, owner, "2026-12-01T00:00:00Z")
	}
	if _, ok := findingAt(Walk(live("")), "spec.healthCheckNodePort"); ok {
		t.Error("an allocated health-check node port is reported")
	}
	if f, ok := findingAt(Walk(live(`"f:healthCheckNodePort":{},`)), "spec.healthCheckNodePort"); !ok || f.Class != FullKubernetes {
		t.Errorf("an owned health-check node port: %+v (found %v)", f, ok)
	}
	if _, ok := findingAt(Walk(live("")), "spec.ports[0].nodePort"); ok {
		t.Error("an allocated node port is reported")
	}
	// Managed fields reset, then a partial server-side apply claims the
	// port and externalTrafficPolicy but not the node ports: the anchors
	// are owned only since that later write, so allocation is not
	// established and both ports stay findings.
	for _, p := range []string{"spec.healthCheckNodePort", "spec.ports[0].nodePort"} {
		if f, ok := findingAt(Walk(liveAt(t, "", "2026-12-03T00:00:00Z")), p); !ok || f.Class != FullKubernetes {
			t.Errorf("anchor owned after creation: %s %+v (found %v)", p, f, ok)
		}
	}
	// An existing LoadBalancer Service updated by its original field
	// manager: Kubernetes moved that manager's time past creationTimestamp,
	// and no manager owns the node ports. Allocation is possible but not
	// established, so each port is a finding whose reason names its
	// provenance unknown, not a port the workload requested.
	for _, p := range []string{"spec.healthCheckNodePort", "spec.ports[0].nodePort"} {
		f, ok := findingAt(Walk(liveAt(t, "", "2026-12-01T00:10:00Z")), p)
		if !ok || f.Class != rNodePort.Class || f.Row != rNodePort.Name() {
			t.Errorf("updated by the original manager: %s %+v (found %v)", p, f, ok)
			continue
		}
		if f.Reason == rNodePort.Concept || !strings.Contains(f.Reason, "unknown provenance") || !strings.Contains(f.Note, "manifest the Service was applied from") {
			t.Errorf("updated by the original manager: %s reason %q note %q; want the unknown-provenance finding", p, f.Reason, f.Note)
		}
	}
	// A manager that owns the node port requested it: the finding keeps the
	// requested-port reason whenever the owner's entry was recorded.
	if f, ok := findingAt(Walk(liveAt(t, `"f:healthCheckNodePort":{},`, "2026-12-01T00:10:00Z")), "spec.healthCheckNodePort"); !ok || f.Reason != rNodePort.Concept {
		t.Errorf("an owned health-check node port updated later: %+v (found %v)", f, ok)
	}
	// Ownership reset: a later update owns only a label, so neither port's
	// provenance is known and both stay findings.
	var reset map[string]any
	js := `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s","managedFields":[{"manager":"m","fieldsV1":{"f:metadata":{"f:labels":{"f:tier":{}}}}}]},
		"spec":{"type":"LoadBalancer","externalTrafficPolicy":"Local","healthCheckNodePort":32000,"ports":[{"port":80,"protocol":"TCP","nodePort":31000}]}}`
	if err := json.Unmarshal([]byte(js), &reset); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"spec.healthCheckNodePort", "spec.ports[0].nodePort"} {
		if f, ok := findingAt(Walk(reset), p); !ok || f.Class != FullKubernetes {
			t.Errorf("reset ownership: %s %+v (found %v)", p, f, ok)
		}
	}
	// Ownership reset, then an apply that claims each port's anchor alone
	// (the port entry, externalTrafficPolicy) and not spec.type: that is no
	// record of the request that allocated the ports, so both stay findings.
	var claimed map[string]any
	js = `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s","managedFields":[` +
		`{"manager":"kubectl-label","operation":"Update","fieldsV1":{"f:metadata":{"f:labels":{"f:tier":{}}}}},` +
		`{"manager":"kubectl","operation":"Apply","fieldsV1":{"f:spec":{"f:externalTrafficPolicy":{},"f:ports":{"k:{\"port\":80,\"protocol\":\"TCP\"}":{"f:port":{}}}}}}]},
		"spec":{"type":"LoadBalancer","externalTrafficPolicy":"Local","healthCheckNodePort":32000,"ports":[{"port":80,"protocol":"TCP","nodePort":31000}]}}`
	if err := json.Unmarshal([]byte(js), &claimed); err != nil {
		t.Fatal(err)
	}
	if class, findings := Classify(claimed); class != FullKubernetes {
		t.Errorf("reset, then an apply of the anchors alone: class %s; want full-kubernetes: %+v", class, findings)
	}
	for _, p := range []string{"spec.healthCheckNodePort", "spec.ports[0].nodePort"} {
		if f, ok := findingAt(Walk(claimed), p); !ok || f.Class != FullKubernetes {
			t.Errorf("reset, then an apply of the anchors alone: %s %+v (found %v)", p, f, ok)
		}
	}
	// Split ownership: one manager typed the Service, a second set
	// externalTrafficPolicy and added a port. The first manager's port is
	// allocated; the second's is a finding whether or not it owns the
	// nodePort: claims split between managers establish no allocation
	// (#3386).
	split := func(second string) map[string]any {
		var m map[string]any
		js := `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s","creationTimestamp":"2026-12-01T00:00:00Z","managedFields":[` +
			`{"manager":"a","operation":"Apply","time":"2026-12-01T00:00:00Z","fieldsV1":{"f:spec":{"f:type":{},"f:ports":{"k:{\"port\":80,\"protocol\":\"TCP\"}":{"f:port":{}}}}}},` +
			`{"manager":"b","operation":"Update","time":"2026-12-02T00:00:00Z","fieldsV1":{"f:spec":{"f:externalTrafficPolicy":{},"f:ports":{"k:{\"port\":443,\"protocol\":\"TCP\"}":{` + second + `"f:port":{}}}}}}]},
		"spec":{"type":"LoadBalancer","externalTrafficPolicy":"Local","healthCheckNodePort":32000,"ports":[{"port":80,"protocol":"TCP","nodePort":31000},{"port":443,"protocol":"TCP","nodePort":31443}]}}`
		if err := json.Unmarshal([]byte(js), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, second := range []string{"", `"f:nodePort":{},`} {
		findings := Walk(split(second))
		if f, ok := findingAt(findings, "spec.ports[1].nodePort"); !ok || f.Class != FullKubernetes {
			t.Errorf("split ownership %q: second manager's node port: %+v (found %v)", second, f, ok)
		}
		if _, ok := findingAt(findings, "spec.ports[0].nodePort"); ok {
			t.Errorf("split ownership %q: the first manager's allocated node port is reported", second)
		}
	}
}

// liveAt is a live LoadBalancer Service with externalTrafficPolicy Local,
// created at 2026-12-01T00:00:00Z, whose one managed fields entry, recorded
// at at, owns its type, externalTrafficPolicy, its port's port, and owner.
func liveAt(t *testing.T, owner, at string) map[string]any {
	t.Helper()
	var m map[string]any
	js := `{"apiVersion":"v1","kind":"Service","metadata":{"name":"s","creationTimestamp":"2026-12-01T00:00:00Z","managedFields":[{"manager":"m","operation":"Apply","time":"` + at + `","fieldsV1":{"f:spec":{` + owner + `"f:type":{},"f:externalTrafficPolicy":{},"f:ports":{"k:{\"port\":80,\"protocol\":\"TCP\"}":{"f:port":{}}}}}}]},
		"spec":{"type":"LoadBalancer","externalTrafficPolicy":"Local","healthCheckNodePort":32000,"ports":[{"port":80,"protocol":"TCP","nodePort":31000}]}}`
	if err := json.Unmarshal([]byte(js), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// A claim's data source is classified explicitly, whether the claim is
// standalone or a StatefulSet's claim template: a snapshot restore is out of
// scope, never an empty native volume.
func TestWalk_ClaimDataSource(t *testing.T) {
	const pvc = "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c}\nspec:\n  accessModes: [ReadWriteOnce]\n  storageClassName: fast\n  resources: {requests: {storage: 1Gi}}\n"
	const sts = `apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db}
spec:
  serviceName: db
  selector: {matchLabels: {app: db}}
  template:
    metadata: {labels: {app: db}}
    spec:
      containers: [{name: c, image: i}]
  volumeClaimTemplates:
    - metadata: {name: data}
      spec:
        accessModes: [ReadWriteOnce]
        resources: {requests: {storage: 1Gi}}
`
	snapshot := "{apiGroup: snapshot.storage.k8s.io, kind: VolumeSnapshot, name: s}"
	cases := []struct {
		name, doc, path string
		want            Class
		row             *Rule
	}{
		{"claim", pvc, "", Native, nil},
		{"claim from snapshot", pvc + "  dataSource: " + snapshot + "\n", "spec.dataSource", Unsupported, rSnapshotSource},
		{"claim from snapshot ref", pvc + "  dataSourceRef: " + snapshot + "\n", "spec.dataSourceRef", Unsupported, rSnapshotSource},
		{"claim clone", pvc + "  dataSource: {kind: PersistentVolumeClaim, name: other}\n", "spec.dataSource", FullKubernetes, rVolumeSource},
		{"claim populator", pvc + "  dataSourceRef: {apiGroup: example.com, kind: Populator, name: p}\n", "spec.dataSourceRef", FullKubernetes, rVolumeSource},
		{"claim unknown field", pvc + "  frob: 1\n", "spec.frob", FullKubernetes, rUnknownField},
		{"template", sts, "", Native, nil},
		{"template from snapshot", sts + "        dataSource: " + snapshot + "\n", "spec.volumeClaimTemplates[0].spec.dataSource", Unsupported, rSnapshotSource},
		{"ephemeral from snapshot", podWith("  volumes: [{name: e, ephemeral: {volumeClaimTemplate: {spec: {dataSource: " + snapshot + "}}}}]\n"), "spec.volumes[e].ephemeral.volumeClaimTemplate.spec.dataSource", Unsupported, rSnapshotSource},
	}
	for _, c := range cases {
		class, findings := Classify(doc(t, c.doc))
		if class != c.want {
			t.Errorf("%s: class %s; want %s: %+v", c.name, class, c.want, findings)
		}
		if c.row == nil {
			continue
		}
		if f, ok := findingAt(findings, c.path); !ok || f.Row != c.row.Name() || f.Class != c.want {
			t.Errorf("%s: %s: %+v (found %v); want %q", c.name, c.path, f, ok, c.row.Name())
		}
	}
}

// A PersistentVolume is full Kubernetes by its kind, and its host access is
// still named at its field with the launch-policy reason.
func TestWalk_PersistentVolumeHostPath(t *testing.T) {
	class, findings := Classify(doc(t, `apiVersion: v1
kind: PersistentVolume
metadata: {name: pv}
spec:
  capacity: {storage: 1Gi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  storageClassName: manual
  hostPath: {path: /data}
`))
	if class != FullKubernetes {
		t.Errorf("class %s; want full-kubernetes", class)
	}
	f, ok := findingAt(findings, "spec.hostPath")
	if !ok || f.Row != rHost.Name() || f.Reason != launchPolicy || f.Class != FullKubernetes {
		t.Errorf("spec.hostPath: %+v (found %v); want the host-access finding", f, ok)
	}
	// An unlisted field of a PersistentVolume is named too.
	if _, ok := findingAt(Walk(doc(t, "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: pv}\nspec: {frob: 1}\n")), "spec.frob"); !ok {
		t.Error("unknown PersistentVolume field not named")
	}
}

func TestWalk_DefaultsAreNative(t *testing.T) {
	d := doc(t, `apiVersion: apps/v1
kind: Deployment
metadata: {name: d, namespace: n, uid: u, resourceVersion: "1", generation: 1, creationTimestamp: x, annotations: {a: b}}
spec:
  replicas: 1
  progressDeadlineSeconds: 600
  revisionHistoryLimit: 10
  selector: {matchLabels: {app: d}}
  strategy: {type: RollingUpdate, rollingUpdate: {maxSurge: 25%, maxUnavailable: 25%}}
  template:
    metadata: {labels: {app: d}, creationTimestamp: null}
    spec:
      containers:
        - name: c
          image: i
          imagePullPolicy: IfNotPresent
          terminationMessagePath: /dev/termination-log
          terminationMessagePolicy: File
          resources: {requests: {cpu: 100m, memory: 64Mi, hugepages-2Mi: 1Gi}}
          securityContext: {privileged: false, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}
          ports: [{containerPort: 8080, protocol: TCP}]
      dnsPolicy: ClusterFirst
      restartPolicy: Always
      schedulerName: default-scheduler
      securityContext: {}
      terminationGracePeriodSeconds: 30
      hostNetwork: false
      enableServiceLinks: false
status: {replicas: 1}
`)
	class, findings := Classify(d)
	if class != Native {
		t.Errorf("class %s; want native: %+v", class, findings)
	}
	for _, f := range findings {
		if f.Note != "" {
			t.Errorf("unexpected note %+v", f)
		}
	}
}

// job is a Job with spec lines appended.
func job(spec string) string {
	return "apiVersion: batch/v1\nkind: Job\nmetadata: {name: j}\nspec:\n  template:\n    spec: {containers: [{name: c, image: i}], restartPolicy: Never}\n" + spec
}

func TestWalk_MalformedValueIsUnsupported(t *testing.T) {
	class, findings := Classify(doc(t, "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {containers: oops}\n"))
	if f, ok := findingAt(findings, "spec.containers"); class != Unsupported || !ok {
		t.Errorf("class %s, %+v", class, f)
	}

	// A known field of no rule of its own still has a type: a value of the
	// wrong type is named at its path, never native.
	for _, c := range []struct{ doc, path string }{
		{"apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: {repo: x}}]\n", "spec.containers[c].image"},
		{"apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: i, command: [1]}]\n", "spec.containers[c].command[0]"},
		{"apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: i, ports: [{containerPort: http}]}]\n", "spec.containers[c].ports[0].containerPort"},
		{podWith("  hostNetwork: \"false\"\n"), "spec.hostNetwork"},
		{"apiVersion: v1\nkind: Pod\nmetadata: {name: [p]}\nspec:\n  containers: [{name: c, image: i}]\n", "metadata.name"},
		{svc("  type: [LoadBalancer]\n"), "spec.type"},
		{"apiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec:\n  ports: [{port: \"80\"}]\n", "spec.ports[0].port"},
		// Kubernetes number fields are integers: a quoted count or a
		// fraction is malformed, not native.
		{"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\nspec:\n  replicas: \"2\"\n  selector: {matchLabels: {app: d}}\n  template:\n    metadata: {labels: {app: d}}\n    spec: {containers: [{name: c, image: i}]}\n", "spec.replicas"},
		{"apiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec:\n  ports: [{port: 80.5}]\n", "spec.ports[0].port"},
		{`{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{"ports":[{"port":80,"nodePort":30080.5}],"type":"NodePort"}}`, "spec.ports[0].nodePort"},
		// The other mapped integer fields: Job, HPA and pod counts.
		{"apiVersion: batch/v1\nkind: Job\nmetadata: {name: j}\nspec:\n  parallelism: \"2\"\n  template:\n    spec: {restartPolicy: Never, containers: [{name: c, image: i}]}\n", "spec.parallelism"},
		{"apiVersion: batch/v1\nkind: Job\nmetadata: {name: j}\nspec:\n  completions: 1.5\n  template:\n    spec: {restartPolicy: Never, containers: [{name: c, image: i}]}\n", "spec.completions"},
		{"apiVersion: batch/v1\nkind: Job\nmetadata: {name: j}\nspec:\n  ttlSecondsAfterFinished: \"60\"\n  template:\n    spec: {restartPolicy: Never, containers: [{name: c, image: i}]}\n", "spec.ttlSecondsAfterFinished"},
		{"apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec:\n  scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: d}\n  maxReplicas: 3\n  minReplicas: \"1\"\n", "spec.minReplicas"},
		{"apiVersion: autoscaling/v1\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec:\n  scaleTargetRef: {apiVersion: apps/v1, kind: Deployment, name: d}\n  maxReplicas: 2.5\n  minReplicas: 1\n  targetCPUUtilizationPercentage: 50\n", "spec.maxReplicas"},
		{"apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  priority: \"10\"\n  containers: [{name: c, image: i}]\n", "spec.priority"},
		{"apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  securityContext: {runAsUser: \"1000\"}\n  containers: [{name: c, image: i}]\n", "spec.securityContext.runAsUser"},
		// Every known integer field is checked, not only those with a rule
		// of their own: Job counts, HPA replica bounds and the rest.
		{job("  parallelism: 1.5\n"), "spec.parallelism"},
		{job("  completions: \"3\"\n"), "spec.completions"},
		{job("  ttlSecondsAfterFinished: 0.5\n"), "spec.ttlSecondsAfterFinished"},
		{job("  backoffLimitPerIndex: \"1\"\n"), "spec.backoffLimitPerIndex"},
		{job("  maxFailedIndexes: 1.5\n"), "spec.maxFailedIndexes"},
		{"apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec: {minReplicas: 1.5, maxReplicas: 3}\n", "spec.minReplicas"},
		{"apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec: {maxReplicas: \"3\"}\n", "spec.maxReplicas"},
		{"apiVersion: autoscaling/v1\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec: {maxReplicas: 3, targetCPUUtilizationPercentage: 50.5}\n", "spec.targetCPUUtilizationPercentage"},
		{podWith("  priority: \"10\"\n"), "spec.priority"},
		{podWith("  securityContext: {runAsUser: 1000.5}\n"), "spec.securityContext.runAsUser"},
		{podWith("  securityContext: {fsGroup: \"2000\"}\n"), "spec.securityContext.fsGroup"},
		{podWith("  volumes: [{name: v, projected: {defaultMode: 420.5, sources: []}}]\n"), "spec.volumes[v].projected.defaultMode"},
		{"apiVersion: scheduling.k8s.io/v1\nkind: PriorityClass\nmetadata: {name: p}\nvalue: \"10\"\n", "value"},
		{"apiVersion: v1\nkind: Pod\nmetadata: {name: p, deletionGracePeriodSeconds: 1.5}\nspec:\n  containers: [{name: c, image: i}]\n", "metadata.deletionGracePeriodSeconds"},
		// A whole number outside the field's Kubernetes integer type does
		// not decode into it: int32 fields above 2^31-1 or below -2^31,
		// int64 fields beyond 2^63, in YAML and in JSON.
		{"apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec: {maxReplicas: 2147483648}\n", "spec.maxReplicas"},
		{`{"apiVersion":"autoscaling/v2","kind":"HorizontalPodAutoscaler","metadata":{"name":"h"},"spec":{"maxReplicas":2147483648}}`, "spec.maxReplicas"},
		{"apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec: {minReplicas: -2147483649, maxReplicas: 3}\n", "spec.minReplicas"},
		{job("  parallelism: 4294967296\n"), "spec.parallelism"},
		{podWith("  securityContext: {runAsUser: 9223372036854775808}\n"), "spec.securityContext.runAsUser"},
		{`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i"}],"activeDeadlineSeconds":1e19}}`, "spec.activeDeadlineSeconds"},
	} {
		class, findings := Classify(doc(t, c.doc))
		f, ok := findingAt(findings, c.path)
		if class != Unsupported || !ok || f.Row != rMalformed.Name() {
			t.Errorf("%s: class %s, %+v (found %v); want the malformed finding: %+v", c.path, class, f, ok, findings)
		}
	}
	// JSON numbers (a live cluster's stream) are numbers.
	var m map[string]any
	if err := json.Unmarshal([]byte(`{"apiVersion":"v1","kind":"Service","metadata":{"name":"s"},"spec":{"ports":[{"port":80,"protocol":"TCP"}]}}`), &m); err != nil {
		t.Fatal(err)
	}
	if class, findings := Classify(m); class != Native {
		t.Errorf("JSON Service: %s %+v", class, findings)
	}
	// The bounds themselves fit: int32 and int64 extremes are not
	// malformed, and an int64 field takes a value beyond int32.
	for _, y := range []string{
		"apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: h}\nspec: {minReplicas: -2147483648, maxReplicas: 2147483647}\n",
		podWith("  securityContext: {runAsUser: 9223372036854775807, fsGroup: 4294967296}\n  activeDeadlineSeconds: 4294967296\n"),
		`{"apiVersion":"autoscaling/v2","kind":"HorizontalPodAutoscaler","metadata":{"name":"h"},"spec":{"maxReplicas":2147483647}}`,
	} {
		for _, f := range Walk(doc(t, y)) {
			if f.Row == rMalformed.Name() {
				t.Errorf("%q: in-range value reported malformed: %+v", y, f)
			}
		}
	}
	// A number kept as its token (json.Number) is checked by its exact
	// value, not by the float64 it rounds to: -9223372036854775809 rounds
	// to the int64 minimum but is below it (#3386).
	for _, c := range []struct {
		js        string
		path      string
		malformed bool
	}{
		{`{"securityContext":{"runAsUser":-9223372036854775809}}`, "spec.securityContext.runAsUser", true},
		{`{"securityContext":{"runAsUser":9223372036854775808}}`, "spec.securityContext.runAsUser", true},
		{`{"securityContext":{"runAsUser":-9223372036854775808}}`, "spec.securityContext.runAsUser", false},
		{`{"securityContext":{"runAsUser":9223372036854775807}}`, "spec.securityContext.runAsUser", false},
		{`{"securityContext":{"runAsUser":1000.5}}`, "spec.securityContext.runAsUser", true},
		{`{"securityContext":{"runAsUser":1e3}}`, "spec.securityContext.runAsUser", false},
		{`{"priority":2147483648}`, "spec.priority", true},
		{`{"priority":-2147483648}`, "spec.priority", false},
	} {
		js := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c","image":"i"}],` + c.js[1:] + `}`
		dec := json.NewDecoder(strings.NewReader(js))
		dec.UseNumber()
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		f, ok := findingAt(Walk(m), c.path)
		if got := ok && f.Row == rMalformed.Name(); got != c.malformed {
			t.Errorf("%s: malformed %v, want %v: %+v", c.js, got, c.malformed, f)
		}
	}
}

func TestClass_StringAndParse(t *testing.T) {
	for c := Native; c <= Unsupported; c++ {
		got, err := ParseClass(c.String())
		if err != nil || got != c {
			t.Errorf("ParseClass(%q) = %v, %v", c.String(), got, err)
		}
	}
	if _, err := ParseClass("mostly-native"); err == nil {
		t.Error("an unknown class name is accepted")
	}
	if s := Class(9).String(); s != "class(9)" {
		t.Errorf("Class(9) = %q", s)
	}
}

func TestLookup(t *testing.T) {
	if kr, served, ok := Lookup("apps/v1", "Deployment"); !ok || !served || kr.Rule.Name() != rReplicas.Name() || kr.Rule == rReplicas {
		t.Errorf("apps/v1 Deployment: %v %v %v", kr, served, ok)
	}
	if _, served, ok := Lookup("apps/v1beta1", "Deployment"); !ok || served {
		t.Errorf("apps/v1beta1 Deployment: served %v ok %v", served, ok)
	}
	if _, _, ok := Lookup("example.com/v1", "Widget"); ok {
		t.Error("a custom resource is in the table")
	}
}

// A caller that changes what Lookup returns changes no classification.
func TestLookup_ResultIsDetached(t *testing.T) {
	before, _ := Classify(doc(t, deploy))
	kr, _, _ := Lookup("apps/v1", "Deployment")
	kr.Rule.Class = Unsupported
	kr.Rule.Concept = "changed"
	kr.Rule.Rows[0] = "changed"
	kr.Versions[0] = "v9"
	after, findings := Classify(doc(t, deploy))
	if after != before || findings[0].Row != rReplicas.Name() || findings[0].Reason == "changed" {
		t.Errorf("classification changed: %s -> %s, %+v", before, after, findings[0])
	}
	again, served, _ := Lookup("apps/v1", "Deployment")
	if !served || again.Rule.Class != Native || again.Rule.Rows[0] == "changed" || again.Versions[0] != "v1" {
		t.Errorf("table entry changed: %+v %+v", again, again.Rule)
	}
}

// docsTables renders the generated part of the engineering document.
func docsTables() string {
	var b strings.Builder
	b.WriteString("| Kubernetes kind or field | Class | Native concept or reason | Note |\n|---|---|---|---|\n")
	for _, r := range ruleTable {
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", r.Name(), r.Class, r.Concept, r.Note)
	}
	b.WriteString("\n| apiVersion | Kind | Rule |\n|---|---|---|\n")
	keys := make([]string, 0, len(kinds))
	for k := range kinds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		kr := kinds[k]
		var vs []string
		for _, v := range kr.Versions {
			if kr.Group == "" {
				vs = append(vs, "`"+v+"`")
			} else {
				vs = append(vs, "`"+kr.Group+"/"+v+"`")
			}
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", strings.Join(vs, ", "), kr.Kind, kr.Rule.Name())
	}
	return b.String()
}

const (
	tableBegin = "<!-- generated by pkg/kubemap TestDocsTableMatchesRules -update: begin -->\n"
	tableEnd   = "<!-- generated: end -->\n"
)

func TestDocsTableMatchesRules(t *testing.T) {
	b, err := os.ReadFile(engineeringDoc)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	i, j := strings.Index(text, tableBegin), strings.Index(text, tableEnd)
	if i < 0 || j < i {
		t.Fatalf("%s: no generated table markers", engineeringDoc)
	}
	want := docsTables()
	got := text[i+len(tableBegin) : j]
	if got == want {
		return
	}
	if *update {
		if err := os.WriteFile(engineeringDoc, []byte(text[:i+len(tableBegin)]+want+text[j:]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("%s is not the rules' table; run go test -tags kubernetes ./pkg/kubemap -run TestDocsTableMatchesRules -update", engineeringDoc)
}

func FuzzWalk(f *testing.F) {
	for _, c := range rowCases {
		var m map[string]any
		if err := yaml.Unmarshal([]byte(c.doc), &m); err == nil {
			if js, err := json.Marshal(m); err == nil {
				f.Add(js)
			}
		}
	}
	f.Add([]byte(`{"apiVersion":"v1","kind":"Pod","spec":{"containers":[1,"x",{"name":"a.b"}],"volumes":{}}}`))
	f.Fuzz(func(t *testing.T, js []byte) {
		var m map[string]any
		if json.Unmarshal(js, &m) != nil {
			return
		}
		findings := Walk(m)
		if len(findings) == 0 {
			t.Fatal("no findings")
		}
		for _, fd := range findings {
			if fd.Class < Native || fd.Class > Unsupported || fd.Row == "" || fd.Reason == "" || fd.Path == "" {
				t.Fatalf("finding %+v", fd)
			}
		}
	})
}
