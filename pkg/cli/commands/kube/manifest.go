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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Object is one Kubernetes object read from a manifest, a rendered chart or a
// live cluster, held as its generic document: no Kubernetes type is linked.
type Object struct {
	// Source is the file, "-" for standard input, or "cluster" for the
	// reader plugin.
	Source string
	// Doc is the 1-based document number within Source.
	Doc        int
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	// Fields is the whole decoded document.
	Fields map[string]any
}

// manifestExts are the file extensions read when a directory is named.
var manifestExts = map[string]bool{".yaml": true, ".yml": true, ".json": true}

// ReadPaths reads every object of the named files and directories, in order;
// a directory is walked for .yaml, .yml and .json files in lexical order, and
// "-" reads stdin.
func ReadPaths(paths []string, stdin io.Reader) ([]Object, error) {
	var docs []document
	for _, p := range paths {
		if p == "-" {
			got, err := decodeStream("-", stdin)
			if err != nil {
				return nil, err
			}
			docs = append(docs, got...)
			continue
		}
		files, err := manifestFiles(p)
		if err != nil {
			return nil, &ManifestError{Source: p, Err: err}
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, &ManifestError{Source: f, Err: err}
			}
			got, err := decodeStream(f, bytes.NewReader(data))
			if err != nil {
				return nil, err
			}
			docs = append(docs, got...)
		}
	}
	return expandDeclared(docs)
}

func manifestFiles(p string) ([]string, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{p}, nil
	}
	var files []string
	err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && manifestExts[strings.ToLower(filepath.Ext(path))] {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// ReadStream reads a YAML or JSON multi-document stream: a manifest set or
// `helm template` output. Empty documents are skipped; a List envelope
// (listKinds.envelope) is flattened into its items, a custom resource's typed
// list by the listKind its CustomResourceDefinition in the stream declares. A
// document without apiVersion or kind is refused with a ManifestError naming
// it.
func ReadStream(source string, r io.Reader) ([]Object, error) {
	docs, err := decodeStream(source, r)
	if err != nil {
		return nil, err
	}
	return expandDeclared(docs)
}

// document is one decoded, non-empty document of a stream.
type document struct {
	source string
	doc    int
	fields map[string]any
}

// decodeStream decodes every non-empty document of a stream.
func decodeStream(source string, r io.Reader) ([]document, error) {
	dec := yaml.NewDecoder(r)
	var docs []document
	for doc := 1; ; doc++ {
		fields, err := decodeDoc(dec)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, &ManifestError{Source: source, Doc: doc, Err: err}
		}
		if len(fields) == 0 {
			continue
		}
		docs = append(docs, document{source: source, doc: doc, fields: fields})
	}
}

// decodeDoc decodes the next document into generic values. An integer token
// beyond int64 and uint64 (-9223372036854775809) is kept exact as a
// json.Number: yaml.v3 would decode it as the float64 it rounds to
// (-9223372036854775808), which a field's range check would accept.
func decodeDoc(dec *yaml.Decoder) (map[string]any, error) {
	var n yaml.Node
	if err := dec.Decode(&n); err != nil {
		return nil, err
	}
	marks, err := markBigInts(&n)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	if err := n.Decode(&fields); err != nil {
		return nil, err
	}
	if len(marks) > 0 {
		unmarkBigInts(fields, marks)
	}
	return fields, nil
}

// markBigInts rewrites every plain scalar value that is a decimal integer
// beyond int64 and uint64 into a token string, and returns the tokens with
// the exact numbers they stand for. A token is a random per-document nonce
// and a counter: the table, not a prefix reserved in the user's data, says
// which strings were rewritten, so every string a manifest carries decodes
// as itself.
func markBigInts(n *yaml.Node) (map[string]json.Number, error) {
	var marks map[string]json.Number
	var nonce string
	var walk func(n *yaml.Node, key bool) error
	walk = func(n *yaml.Node, key bool) error {
		if n.Kind == yaml.ScalarNode {
			i, ok := bigIntToken(n)
			if !ok || key {
				return nil
			}
			if marks == nil {
				var b [16]byte
				if _, err := rand.Read(b[:]); err != nil {
					return err
				}
				nonce = "\x00kube-int:" + hex.EncodeToString(b[:]) + ":"
				marks = map[string]json.Number{}
			}
			tok := nonce + strconv.Itoa(len(marks))
			marks[tok] = json.Number(i.String())
			n.Tag, n.Value, n.Style = "!!str", tok, 0
			return nil
		}
		for i, c := range n.Content {
			if err := walk(c, n.Kind == yaml.MappingNode && i%2 == 0); err != nil {
				return err
			}
		}
		return nil
	}
	return marks, walk(n, false)
}

// bigIntToken is the exact value of a plain scalar that resolves to a
// number and is a decimal integer literal outside int64 and uint64.
func bigIntToken(n *yaml.Node) (*big.Int, bool) {
	if n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return nil, false
	}
	if tag := n.ShortTag(); tag != "!!int" && tag != "!!float" {
		return nil, false
	}
	plain := strings.ReplaceAll(n.Value, "_", "")
	digits := strings.TrimLeft(plain, "+-")
	if digits == "" || len(plain)-len(digits) > 1 || strings.Trim(digits, "0123456789") != "" {
		return nil, false
	}
	if _, err := strconv.ParseInt(plain, 0, 64); err == nil {
		return nil, false
	}
	if _, err := strconv.ParseUint(plain, 0, 64); err == nil {
		return nil, false
	}
	return new(big.Int).SetString(strings.TrimPrefix(plain, "+"), 10)
}

// unmarkBigInts turns every string markBigInts made back into a json.Number
// of its exact value.
func unmarkBigInts(v any, marks map[string]json.Number) any {
	switch x := v.(type) {
	case string:
		if num, ok := marks[x]; ok {
			return num
		}
	case map[string]any:
		for k, e := range x {
			x[k] = unmarkBigInts(e, marks)
		}
	case []any:
		for i, e := range x {
			x[i] = unmarkBigInts(e, marks)
		}
	}
	return v
}

// expandDeclared is the objects of docs with the typed lists the
// CustomResourceDefinitions among them declare: the CRDs are found with the
// built-in lists alone (a CustomResourceDefinitionList or a v1 List of them
// is flattened), then every document is read again knowing their listKinds.
func expandDeclared(docs []document) ([]Object, error) {
	objs, err := expand(docs, nil)
	if err != nil {
		return nil, err
	}
	declared := listKinds{}
	for _, o := range objs {
		declared.addCRD(o)
	}
	if len(declared) == 0 {
		return objs, nil
	}
	return expand(docs, declared)
}

// expand is the objects of docs, Lists flattened by the built-in identities
// and by declared.
func expand(docs []document, declared listKinds) ([]Object, error) {
	var objs []Object
	for _, d := range docs {
		got, err := objectsAt(d.source, d.doc, d.fields, 0, declared)
		if err != nil {
			return nil, err
		}
		objs = append(objs, got...)
	}
	return objs, nil
}

// maxListDepth bounds how deeply Lists may nest in one document.
const maxListDepth = 32

// objectsAt is the objects of one document: the document itself, or every
// item of a List, flattened recursively so a List inside a List yields its
// members too, each with the outer document's source and number. A member of
// a typed list that carries neither apiVersion nor kind, as a raw LIST
// response leaves them, takes the list's apiVersion and its member kind (the
// catalog's, or the CustomResourceDefinition's spec.names.kind); a member of
// the generic v1 List must name its own.
func objectsAt(source string, doc int, fields map[string]any, depth int, declared listKinds) ([]Object, error) {
	obj, err := objectOf(source, doc, fields)
	if err != nil {
		return nil, err
	}
	member, isList := declared.envelope(obj.APIVersion, obj.Kind)
	if !isList || fields["items"] == nil {
		return []Object{obj}, nil
	}
	if depth >= maxListDepth {
		return nil, &ManifestError{Source: source, Doc: doc, Err: fmt.Errorf("Lists nest deeper than %d", maxListDepth)}
	}
	items, ok := fields["items"].([]any)
	if !ok {
		return nil, &ManifestError{Source: source, Doc: doc, Err: fmt.Errorf("%s items is not a list", obj.Kind)}
	}
	var objs []Object
	for i, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, &ManifestError{Source: source, Doc: doc, Err: fmt.Errorf("%s item %d is not an object", obj.Kind, i)}
		}
		if member != "" && m["apiVersion"] == nil && m["kind"] == nil {
			m = maps.Clone(m)
			m["apiVersion"], m["kind"] = obj.APIVersion, member
		}
		got, err := objectsAt(source, doc, m, depth+1, declared)
		if err != nil {
			return nil, err
		}
		objs = append(objs, got...)
	}
	return objs, nil
}

// listKinds is the typed lists custom resources declare, as "apiVersion
// kind" identities to the member kind they hold: the listKind of each
// version of a CustomResourceDefinition, to its spec.names.kind.
type listKinds map[string]string

// envelope is true when an apiVersion and kind name a Kubernetes list
// envelope, by exact API identity: the generic v1 List; a typed list
// Kubernetes itself serves at that version (builtinList: PodList, apps/v1
// DeploymentList, networking.k8s.io/v1 ServiceCIDRList); or the listKind a
// CustomResourceDefinition declares for that group and version. Nothing else
// is a List, whatever its items hold: a custom AllowList whose items are
// Allow objects of its own apiVersion is an ordinary object assessed as one.
// member is the kind a typed list holds ("" for the generic v1 List, whose
// members carry their own identities, and for a declared list whose kind is
// not named).
func (l listKinds) envelope(apiVersion, kind string) (member string, ok bool) {
	if apiVersion == "v1" && kind == "List" {
		return "", true
	}
	if member, ok := builtinMember(apiVersion, kind); ok {
		return member, true
	}
	member, ok = l[apiVersion+" "+kind]
	return member, ok
}

// addCRD records the listKind of every version of o when o is a
// CustomResourceDefinition: spec.names.listKind, or spec.names.kind+"List"
// when it is not set, for spec.group at each spec.versions name (and the
// v1beta1 spec.version).
func (l listKinds) addCRD(o Object) {
	if o.Kind != "CustomResourceDefinition" || (o.APIVersion != "apiextensions.k8s.io/v1" && o.APIVersion != "apiextensions.k8s.io/v1beta1") {
		return
	}
	spec, _ := o.Fields["spec"].(map[string]any)
	group, _ := spec["group"].(string)
	names, _ := spec["names"].(map[string]any)
	kind, _ := names["kind"].(string)
	listKind, _ := names["listKind"].(string)
	if listKind == "" {
		if kind == "" {
			return
		}
		listKind = kind + "List"
	}
	if group == "" {
		return
	}
	var versions []string
	if v, ok := spec["version"].(string); ok && v != "" {
		versions = append(versions, v)
	}
	vs, _ := spec["versions"].([]any)
	for _, v := range vs {
		m, _ := v.(map[string]any)
		if name, ok := m["name"].(string); ok && name != "" {
			versions = append(versions, name)
		}
	}
	for _, v := range versions {
		l[group+"/"+v+" "+listKind] = kind
	}
}

func objectOf(source string, doc int, fields map[string]any) (Object, error) {
	apiVersion, _ := fields["apiVersion"].(string)
	kind, _ := fields["kind"].(string)
	if apiVersion == "" || kind == "" {
		return Object{}, &ManifestError{Source: source, Doc: doc, Err: errors.New("not a Kubernetes object: apiVersion and kind are required")}
	}
	obj := Object{Source: source, Doc: doc, APIVersion: apiVersion, Kind: kind, Fields: fields}
	if meta, ok := fields["metadata"].(map[string]any); ok {
		obj.Name, _ = meta["name"].(string)
		obj.Namespace, _ = meta["namespace"].(string)
	}
	return obj, nil
}
