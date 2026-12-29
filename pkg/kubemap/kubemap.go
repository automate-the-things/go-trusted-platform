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
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Class is where an object or a field runs, from best to worst.
type Class int

const (
	// Native: the kind and the field have a native concept; import carries it.
	Native Class = iota
	// APIFront: an unmodified API server and ordinary Pods serve it; import
	// refuses it.
	APIFront
	// FullKubernetes: it needs a kubelet node or host access.
	FullKubernetes
	// Unsupported: no path serves it.
	Unsupported
)

var classNames = [...]string{"native", "api-front", "full-kubernetes", "unsupported"}

// String is the class's name in reports and in --fail-on.
func (c Class) String() string {
	if c < Native || c > Unsupported {
		return "class(" + strconv.Itoa(int(c)) + ")"
	}
	return classNames[c]
}

// ParseClass reads a class name as String writes it.
func ParseClass(s string) (Class, error) {
	for i, n := range classNames {
		if s == n {
			return Class(i), nil
		}
	}
	return 0, fmt.Errorf("kubemap: unknown class %q: want one of %s", s, strings.Join(classNames[:], ", "))
}

// Rule is one entry of the mapping table: a kind or field, its class, and its
// native concept (Native) or the reason it is not native.
type Rule struct {
	// Rows are the first-column texts of the rows of
	// docs/kubernetes/architecture.md §7 and §6.3 this rule implements, or
	// one name of its own for a kind or field those tables do not list.
	Rows []string
	// Class is the class of an object or field the rule matches.
	Class Class
	// Concept is the native concept, or the reason the class is not native.
	Concept string
	// Note is an effect that is lost but harmless; it does not change the
	// class.
	Note string
}

// Name is the rule's rows joined, as the docs table writes it.
func (r *Rule) Name() string { return strings.Join(r.Rows, "; ") }

// Finding is one rule matched at one place of an object.
type Finding struct {
	// Path names the field from the document root, with each list element
	// named by its `name` when it has one ("spec.containers[web].image"), by
	// its index when not; "kind" is the object's kind itself.
	Path   string
	Class  Class
	Row    string
	Reason string
	Note   string
}

func (r *Rule) at(path string) Finding {
	return Finding{Path: path, Class: r.Class, Row: r.Name(), Reason: r.Concept, Note: r.Note}
}

// KindRule is the rule of one kind and the known fields of its documents.
type KindRule struct {
	Group    string
	Kind     string
	Versions []string
	Rule     *Rule
	// spec is the known fields beside apiVersion, kind, metadata and status;
	// nil means the fields are not walked (the kind's rule covers them all).
	spec map[string]field
}

// Lookup is the rule of a kind as an apiVersion names it. ok is false when
// the kind is not in the table; served is false when it is, but not at that
// version. The result is a copy: changing it changes no classification.
func Lookup(apiVersion, kind string) (kr *KindRule, served, ok bool) {
	in, served, ok := lookup(apiVersion, kind)
	if !ok {
		return nil, false, false
	}
	return in.detached(), served, true
}

// lookup is Lookup on the table's own entries, for the walker.
func lookup(apiVersion, kind string) (kr *KindRule, served, ok bool) {
	group, version := splitAPIVersion(apiVersion)
	kr, ok = kinds[group+"/"+kind]
	if !ok {
		return nil, false, false
	}
	for _, v := range kr.Versions {
		if v == version {
			return kr, true, true
		}
	}
	return kr, false, true
}

// detached is a deep copy of the entry's exported parts: its versions, its
// rule and the rule's rows. The field schema stays unexported and shared;
// nothing outside the package can reach it.
func (kr *KindRule) detached() *KindRule {
	out := *kr
	out.Versions = append([]string(nil), kr.Versions...)
	r := *kr.Rule
	r.Rows = append([]string(nil), kr.Rule.Rows...)
	out.Rule = &r
	return &out
}

func splitAPIVersion(apiVersion string) (group, version string) {
	if i := strings.LastIndex(apiVersion, "/"); i >= 0 {
		return apiVersion[:i], apiVersion[i+1:]
	}
	return "", apiVersion
}

// builtinGroup is true for the groups Kubernetes itself serves.
func builtinGroup(group string) bool {
	switch group {
	case "", "apps", "batch", "autoscaling", "policy", "extensions":
		return true
	case "gateway.networking.k8s.io", "snapshot.storage.k8s.io":
		// Kubernetes projects that ship as CRDs; no API server serves them
		// on its own.
		return false
	}
	return strings.HasSuffix(group, ".k8s.io")
}

// Walk classifies one document: the first finding is the kind's, then one per
// field that has a rule of its own, a note, or no rule at all, in document
// order (keys sorted). It never returns an empty list.
func Walk(doc map[string]any) []Finding {
	apiVersion, _ := doc["apiVersion"].(string)
	kind, _ := doc["kind"].(string)
	if apiVersion == "" || kind == "" {
		return []Finding{rMalformed.at("kind")}
	}
	kr, served, ok := lookup(apiVersion, kind)
	switch {
	case !ok && builtinGroup(groupOf(apiVersion)) && removedVersion(apiVersion, kind):
		// Checked before the unlisted-kind fallback: full Kubernetes serves
		// every upstream kind, but not at a version it no longer serves.
		return []Finding{rUnservedVersion.at("apiVersion")}
	case !ok && builtinGroup(groupOf(apiVersion)):
		return []Finding{rUnknownKind.at("kind")}
	case !ok:
		return []Finding{rCustomResource.at("kind")}
	case !served:
		return []Finding{rUnservedVersion.at("apiVersion")}
	}
	out := []Finding{kr.Rule.at("kind")}
	if kr.spec == nil {
		return out
	}
	w := walker{out: out, root: doc}
	w.object(doc, topLevel(kr.spec), "")
	return w.out
}

// removedVersions is every built-in group version no supported Kubernetes
// minor (1.36 and later) serves any kind at: each was removed upstream and
// none was brought back for a newer kind. A group version a newer kind
// reuses (admissionregistration.k8s.io/v1beta1, certificates.k8s.io/v1beta1,
// networking.k8s.io/v1beta1, ...) is not here; its listed kinds are checked
// against their own versions.
var removedVersions = map[string]bool{
	"apps/v1alpha1": true, "apps/v1beta1": true, "apps/v1beta2": true,
	"batch/v1beta1": true, "batch/v2alpha1": true,
	"autoscaling/v2beta1": true, "autoscaling/v2beta2": true,
	"policy/v1beta1":                     true,
	"rbac.authorization.k8s.io/v1alpha1": true, "rbac.authorization.k8s.io/v1beta1": true,
	"events.k8s.io/v1beta1":         true,
	"authentication.k8s.io/v1beta1": true, "authorization.k8s.io/v1beta1": true,
	"discovery.k8s.io/v1beta1": true,
	"node.k8s.io/v1alpha1":     true, "node.k8s.io/v1beta1": true,
	"apiextensions.k8s.io/v1beta1": true, "apiregistration.k8s.io/v1beta1": true,
	"scheduling.k8s.io/v1beta1":             true,
	"flowcontrol.apiserver.k8s.io/v1alpha1": true, "flowcontrol.apiserver.k8s.io/v1beta1": true,
	"flowcontrol.apiserver.k8s.io/v1beta2": true, "flowcontrol.apiserver.k8s.io/v1beta3": true,
	"resource.k8s.io/v1alpha1": true, "resource.k8s.io/v1alpha2": true,
}

// removedGroups is every built-in group no supported minor serves at any
// version: the group itself was removed upstream (extensions in 1.22,
// settings.k8s.io with PodPreset in 1.20, auditregistration.k8s.io with
// AuditSink in 1.19).
var removedGroups = map[string]bool{
	"extensions": true, "settings.k8s.io": true, "auditregistration.k8s.io": true,
}

// removedKinds is every built-in kind, by group, no supported minor serves at
// any version, in a group that still serves other kinds: no version of it
// is accepted, so it is never the unlisted kind full Kubernetes serves.
var removedKinds = map[string]bool{
	"policy/PodSecurityPolicy":                true,
	"networking.k8s.io/ClusterCIDR":           true,
	"resource.k8s.io/PodScheduling":           true,
	"resource.k8s.io/PodSchedulingContext":    true,
	"resource.k8s.io/ResourceClass":           true,
	"resource.k8s.io/ResourceClaimParameters": true,
	"resource.k8s.io/ResourceClassParameters": true,
	"settings.k8s.io/PodPreset":               true,
	"auditregistration.k8s.io/AuditSink":      true,
}

// removedVersion is true for an apiVersion and kind of a built-in group that
// no supported minor serves: a removed group version, any version of a
// removed group or of a removed kind, or a core version other than v1.
func removedVersion(apiVersion, kind string) bool {
	group, version := splitAPIVersion(apiVersion)
	if group == "" {
		return version != "v1"
	}
	return removedGroups[group] || removedKinds[group+"/"+kind] || removedVersions[apiVersion]
}

func groupOf(apiVersion string) string {
	g, _ := splitAPIVersion(apiVersion)
	return g
}

// Worst is the class of an object: the worst class of its findings.
func Worst(findings []Finding) Class {
	worst := Native
	for _, f := range findings {
		if f.Class > worst {
			worst = f.Class
		}
	}
	return worst
}

// Classify is Walk and Worst together.
func Classify(doc map[string]any) (Class, []Finding) {
	f := Walk(doc)
	return Worst(f), f
}

// field is a known field: the rule its value picks (nil: no finding of its
// own, it is part of what its parent maps to) and the shape of its value.
// pickIn, when set, picks from the value, the object that holds it and the
// document (its managedFields) instead of pick.
type field struct {
	pick   func(v any) *Rule
	pickIn func(w *walker, parent map[string]any, v any) *Rule
	node   *node
}

type shape int

const (
	shapeAny shape = iota
	shapeObject
	shapeList
	shapeMap
	shapeString
	shapeNumber
	shapeBool
)

// node is the shape of a value: an object with known fields, a list or a map
// of one element shape, a string, a number, a boolean, or any value.
type node struct {
	shape  shape
	fields map[string]field
	elem   *node
	// key picks a rule for each key of a map (nil: no finding).
	key func(k string) *Rule
	// wide marks a number field of Kubernetes type int64; any other number
	// field is an int32.
	wide bool
}

type walker struct {
	out  []Finding
	root map[string]any
}

func (w *walker) add(r *Rule, path string) {
	if r != nil {
		w.out = append(w.out, r.at(path))
	}
}

func join(path, key string) string {
	if key == "" {
		key = `""`
	}
	if path == "" {
		return key
	}
	return path + "." + key
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (w *walker) value(v any, n *node, path string) {
	if n == nil || n.shape == shapeAny || v == nil {
		return
	}
	switch n.shape {
	case shapeObject:
		m, ok := v.(map[string]any)
		if !ok {
			w.add(rMalformed, path)
			return
		}
		w.object(m, n.fields, path)
	case shapeList:
		l, ok := v.([]any)
		if !ok {
			w.add(rMalformed, path)
			return
		}
		for i, e := range l {
			w.value(e, n.elem, path+"["+elemName(e, i)+"]")
		}
	case shapeMap:
		m, ok := v.(map[string]any)
		if !ok {
			w.add(rMalformed, path)
			return
		}
		for _, k := range sortedKeys(m) {
			p := join(path, k)
			if n.key != nil {
				w.add(n.key(k), p)
			}
			w.value(m[k], n.elem, p)
		}
	case shapeString, shapeNumber, shapeBool:
		if n.wrongScalar(v) {
			w.add(rMalformed, path)
		}
	}
}

// wrongScalar is true when n is a scalar shape and v is set but not of it.
func (n *node) wrongScalar(v any) bool {
	if n == nil || v == nil {
		return false
	}
	switch n.shape {
	case shapeNumber:
		return scalarShape(v) != n.shape || !integral(v) || !inRange(v, n.wide)
	case shapeString, shapeBool:
		return scalarShape(v) != n.shape
	}
	return false
}

// integral is true when a decoded number is a whole number: every number
// field of the Kubernetes objects the rules know is an integer, and JSON
// decodes one as float64, so 2.0 is one and 2.5 is not. A json.Number is
// judged by its token (exactInt), not by the float64 it rounds to.
func integral(v any) bool {
	switch x := v.(type) {
	case float64:
		return x == math.Trunc(x) && !math.IsInf(x, 0)
	case float32:
		f := float64(x)
		return f == math.Trunc(f) && !math.IsInf(f, 0)
	case json.Number:
		if _, ok := exactInt(x); ok {
			return true
		}
		f, err := x.Float64()
		return err == nil && integral(f)
	}
	return true
}

// inRange is true when a decoded whole number fits the field's Kubernetes
// integer type, int64 when wide and int32 otherwise: the API server cannot
// decode a value outside it into the field, so the object is malformed.
func inRange(v any, wide bool) bool {
	// Bounds as float64 are exact: -2^31, 2^31, -2^63 and 2^63; a whole
	// number fits when lo <= x < end.
	lo, end, umax := float64(math.MinInt32), float64(1<<31), uint64(math.MaxInt32)
	if wide {
		lo, end, umax = float64(math.MinInt64), float64(1<<63), uint64(math.MaxInt64)
	}
	switch x := v.(type) {
	case int:
		return wide || (x >= math.MinInt32 && x <= math.MaxInt32)
	case int64:
		return wide || (x >= math.MinInt32 && x <= math.MaxInt32)
	case uint:
		return uint64(x) <= umax
	case uint32:
		return uint64(x) <= umax
	case uint64:
		return x <= umax
	case float32:
		return float64(x) >= lo && float64(x) < end
	case float64:
		return x >= lo && x < end
	case json.Number:
		// An integer token is checked by its exact value, never by the
		// float64 it rounds to: -9223372036854775809 is below int64.
		if i, ok := exactInt(x); ok {
			if !i.IsInt64() {
				return false
			}
			return inRange(i.Int64(), wide)
		}
		f, err := x.Float64()
		return err == nil && inRange(f, wide)
	}
	return true
}

// exactInt is the exact value of a number token that is a decimal integer
// literal, of any magnitude: a decoder that keeps the token (json.Number)
// keeps what float64 would round.
func exactInt(n json.Number) (*big.Int, bool) {
	s := strings.TrimPrefix(string(n), "+")
	if s == "" || strings.ContainsAny(s, ".eE") {
		return nil, false
	}
	return new(big.Int).SetString(s, 10)
}

// scalarShape is the shape of a decoded scalar: YAML decodes integers as
// int, JSON every number as float64.
func scalarShape(v any) shape {
	switch v.(type) {
	case string:
		return shapeString
	case bool:
		return shapeBool
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return shapeNumber
	}
	return shapeAny
}

func elemName(e any, i int) string {
	if m, ok := e.(map[string]any); ok {
		if name, ok := m["name"].(string); ok && name != "" && !strings.ContainsAny(name, ".[]") {
			return name
		}
	}
	return strconv.Itoa(i)
}

func (w *walker) object(m map[string]any, fields map[string]field, path string) {
	for _, k := range sortedKeys(m) {
		p := join(path, k)
		f, ok := fields[k]
		if !ok {
			w.add(rUnknownField, p)
			continue
		}
		// A scalar of the wrong type is only malformed: the field's rule
		// reads a value it does not have.
		if !f.node.wrongScalar(m[k]) {
			switch {
			case f.pickIn != nil:
				w.add(f.pickIn(w, m, m[k]), p)
			case f.pick != nil:
				w.add(f.pick(m[k]), p)
			}
		}
		w.value(m[k], f.node, p)
	}
}

// topLevel is a kind's known fields beside the ones every object has.
func topLevel(spec map[string]field) map[string]field {
	out := map[string]field{
		"apiVersion": {},
		"kind":       {},
		"metadata":   {node: metadataNode},
		"status":     {},
	}
	for k, f := range spec {
		out[k] = f
	}
	return out
}

// managedFields is the document's field ownership (metadata.managedFields):
// what a live object carries, one fieldsV1 tree per manager. nil when the
// document has none, as a manifest does not.
func (w *walker) managedFields() []map[string]any {
	md, _ := w.root["metadata"].(map[string]any)
	l, _ := md["managedFields"].([]any)
	var out []map[string]any
	for _, e := range l {
		if m, ok := e.(map[string]any); ok {
			if fv, ok := m["fieldsV1"].(map[string]any); ok {
				out = append(out, fv)
			}
		}
	}
	return out
}

// createdFields is the fieldsV1 of each managed fields entry recorded in the
// second the object was created: its time is the object's creationTimestamp,
// compared as instants to the second (the precision both carry). A reset of
// managed fields drops every such entry, and an entry a later write records
// or changes carries that write's time: an update by the manager that
// created the object moves its entry out of this set (laterFields then holds
// it, and the provenance of a port it leaves unowned is unknown). It cannot
// prove an entry came from the create request: a reset and a re-apply in the
// creation second, or managedFields a client wrote itself, carry the same
// time. nil when the creationTimestamp or an entry's time is not a
// timestamp.
func (w *walker) createdFields() []map[string]any {
	return w.stampedFields(func(at, created time.Time) bool { return at.Equal(created) })
}

// laterFields is the fieldsV1 of each managed fields entry recorded after
// the second the object was created, compared as createdFields compares.
// nil when the creationTimestamp or an entry's time is not a timestamp.
func (w *walker) laterFields() []map[string]any {
	return w.stampedFields(func(at, created time.Time) bool { return at.After(created) })
}

// stampedFields is the fieldsV1 of each managed fields entry whose time,
// truncated to the second, keep accepts against the creationTimestamp
// truncated the same way. nil when the creationTimestamp or an entry's time
// is not a timestamp.
func (w *walker) stampedFields(keep func(at, created time.Time) bool) []map[string]any {
	md, _ := w.root["metadata"].(map[string]any)
	created, ok := stampOf(md["creationTimestamp"])
	if !ok {
		return nil
	}
	created = created.Truncate(time.Second)
	l, _ := md["managedFields"].([]any)
	var out []map[string]any
	for _, e := range l {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		at, ok := stampOf(m["time"])
		if !ok {
			return nil
		}
		if !keep(at.Truncate(time.Second), created) {
			continue
		}
		if fv, ok := m["fieldsV1"].(map[string]any); ok {
			out = append(out, fv)
		}
	}
	return out
}

// stampOf is the instant of a metadata timestamp as a decoder leaves it: an
// RFC 3339 string (JSON, or quoted YAML) or a time.Time (yaml.v3 resolves an
// unquoted YAML timestamp to one). ok is false for anything else.
func stampOf(v any) (time.Time, bool) {
	switch t := v.(type) {
	case time.Time:
		return t, true
	case string:
		p, err := time.Parse(time.RFC3339, t)
		return p, err == nil
	}
	return time.Time{}, false
}

// owned is true when a manager of the document owns the field at path in
// fieldsV1 form ("f:spec", "f:ports", ...). An element of a list is named by
// a "k:{...}" key and matched against elem: every merge key of the key
// equals elem's value. at is the index in path of that list element, or -1.
func owned(trees []map[string]any, path []string, at int, elem map[string]any) bool {
	for _, t := range trees {
		if ownedIn(t, path, at, elem) {
			return true
		}
	}
	return false
}

func ownedIn(t map[string]any, path []string, at int, elem map[string]any) bool {
	if len(path) == 0 {
		return true
	}
	if at == 0 {
		for k, sub := range t {
			m, ok := sub.(map[string]any)
			if ok && strings.HasPrefix(k, "k:") && keyMatches(k[2:], elem) && ownedIn(m, path[1:], at-1, elem) {
				return true
			}
		}
		return false
	}
	sub, ok := t[path[0]].(map[string]any)
	return ok && ownedIn(sub, path[1:], at-1, elem)
}

func keyMatches(key string, elem map[string]any) bool {
	var want map[string]any
	if json.Unmarshal([]byte(key), &want) != nil || len(want) == 0 {
		return false
	}
	for k, v := range want {
		if fmt.Sprint(elem[k]) != fmt.Sprint(v) {
			return false
		}
	}
	return true
}

// explicitPort picks r for a node port a manifest requests. In a document
// with field ownership (a live object), a port no manager owns was allocated
// by the API server (a LoadBalancer Service's default
// allocateLoadBalancerNodePorts, or externalTrafficPolicy Local) and is no
// requirement of the workload: no finding. That is taken to hold only when
// one entry recorded in the second the object was created owns both anchor,
// a field (in the same fieldsV1 form) of the port's context, and the
// Service's spec.type, which a Service must request to have node ports at
// all: the write recorded then typed the Service and did not ask for the
// port, and no manager has claimed the port since. The record cannot prove
// that write was the create request: a reset of managed fields and a
// re-apply in that same second, or managedFields a client wrote itself, look
// the same. Ownership is per field, so a nodePort a manager
// requested is owned by it: r, the port the workload requested. Owning the
// anchor later proves nothing: after managed fields are reset, a server-side
// apply can claim an existing port's anchor and leave its node port, which
// the workload may have requested, unowned; claims split between managers
// establish nothing either, and the port stays r. When one entry owns both
// anchor and spec.type but was recorded after the creation second (Kubernetes
// moves a manager's time when that manager changes its fields, so an
// ordinary update by the Service's original manager does this), allocation
// is possible but not established: the port is a finding of r's class whose
// reason says its provenance is unknown, not that the workload requested it.
// fieldPath is the field in fieldsV1 form; listAt is the index in both paths
// of the list element that holds the port, or -1.
func explicitPort(r *Rule, fieldPath, anchor []string, listAt int) func(*walker, map[string]any, any) *Rule {
	unknown := &Rule{
		Rows:    r.Rows,
		Class:   r.Class,
		Concept: "node port of unknown provenance: the object's field ownership changed after creation, so the assessment cannot tell a port the API server allocated from one the workload requested; " + r.Concept,
		Note:    "re-run the assessment against the manifest the Service was applied from to settle whether the workload requests this node port",
	}
	return func(w *walker, parent map[string]any, v any) *Rule {
		if !isSet(v) {
			return nil
		}
		trees := w.managedFields()
		switch {
		case trees == nil || owned(trees, fieldPath, listAt, parent):
			return r
		case allocated(w.createdFields(), anchor, listAt, parent):
			return nil
		case allocated(w.laterFields(), anchor, listAt, parent):
			return unknown
		}
		return r
	}
}

// serviceTypePath is a Service's spec.type in fieldsV1 form.
var serviceTypePath = []string{"f:spec", "f:type"}

// allocated is true when the ownership record establishes that the API
// server allocated the port: one manager owns both anchor (the port's
// context, set without the port) and the Service's spec.type (node ports
// asked for), so its own request typed the Service and left the port to the
// server. Claims split between managers establish nothing: after a field
// ownership reset one manager can reclaim the existing spec.type and another
// the existing port entry, leaving a node port the workload requested
// unowned, the same record a second manager adding a port would leave. The
// port then stays a finding (docs/SPEC.md row kubernetes-assess). Given
// createdFields it establishes allocation; given laterFields (the one owner
// updated the object after creation) it says only that allocation is
// possible, and the port is a finding of unknown provenance.
func allocated(trees []map[string]any, anchor []string, at int, elem map[string]any) bool {
	for _, t := range trees {
		if ownedIn(t, anchor, at, elem) && ownedIn(t, serviceTypePath, -1, nil) {
			return true
		}
	}
	return false
}

// Pickers of the rule a field's value selects.

// always picks r for any value.
func always(r *Rule) func(any) *Rule { return func(any) *Rule { return r } }

// truthy picks r when the value is true, a non-zero number, or a non-empty
// string, list or map.
func truthy(r *Rule) func(any) *Rule {
	return func(v any) *Rule {
		if isSet(v) {
			return r
		}
		return nil
	}
}

func isSet(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// unless picks r unless the value is one of the defaults Kubernetes fills in
// itself, which change nothing.
func unless(r *Rule, defaults ...any) func(any) *Rule {
	return func(v any) *Rule {
		for _, d := range defaults {
			if fmt.Sprint(v) == fmt.Sprint(d) {
				return nil
			}
		}
		return r
	}
}

// byValue picks the rule of a string value, other for any other value.
func byValue(rules map[string]*Rule, other *Rule) func(any) *Rule {
	return func(v any) *Rule {
		if s, ok := v.(string); ok {
			if r, ok := rules[s]; ok {
				return r
			}
		}
		return other
	}
}

// Shapes.

func obj(fields map[string]field) *node { return &node{shape: shapeObject, fields: fields} }

// Scalar shapes, and known fields of no rule of their own that must have one.
var (
	strNode   = &node{shape: shapeString}
	numNode   = &node{shape: shapeNumber}
	boolNode  = &node{shape: shapeBool}
	str       = field{node: strNode}
	num       = field{node: numNode}
	num64Node = &node{shape: shapeNumber, wide: true}
	num64     = field{node: num64Node}
	boolean   = field{node: boolNode}
	strs      = field{node: list(strNode)}
)

func list(elem *node) *node { return &node{shape: shapeList, elem: elem} }
func dict(key func(string) *Rule, elem *node) *node {
	return &node{shape: shapeMap, key: key, elem: elem}
}

// is is a field whose every value maps to r.
func is(r *Rule, n *node) field { return field{pick: always(r), node: n} }

// part is a field with no rule of its own.
func part(n *node) field { return field{node: n} }

// when is a field whose value picks its rule.
func when(pick func(any) *Rule, n *node) field { return field{pick: pick, node: n} }
