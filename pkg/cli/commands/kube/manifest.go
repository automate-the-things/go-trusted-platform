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
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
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
	var objs []Object
	for _, p := range paths {
		if p == "-" {
			got, err := ReadStream("-", stdin)
			if err != nil {
				return nil, err
			}
			objs = append(objs, got...)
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
			got, err := ReadStream(f, bytes.NewReader(data))
			if err != nil {
				return nil, err
			}
			objs = append(objs, got...)
		}
	}
	return objs, nil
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

// ReadStream reads a YAML or JSON multi-document stream: a manifest set,
// `helm template` output, or the reader plugin's output. Empty documents are
// skipped; a List envelope (listEnvelope) is flattened into its items. A document without
// apiVersion or kind is refused with a ManifestError naming it.
func ReadStream(source string, r io.Reader) ([]Object, error) {
	dec := yaml.NewDecoder(r)
	var objs []Object
	for doc := 1; ; doc++ {
		var fields map[string]any
		err := dec.Decode(&fields)
		if errors.Is(err, io.EOF) {
			return objs, nil
		}
		if err != nil {
			return nil, &ManifestError{Source: source, Doc: doc, Err: err}
		}
		if len(fields) == 0 {
			continue
		}
		got, err := objectsOf(source, doc, fields)
		if err != nil {
			return nil, err
		}
		objs = append(objs, got...)
	}
}

// maxListDepth bounds how deeply Lists may nest in one document.
const maxListDepth = 32

// objectsOf is the objects of one document: the document itself, or every
// item of a List, flattened recursively so a List inside a List yields its
// members too, each with the outer document's source and number.
func objectsOf(source string, doc int, fields map[string]any) ([]Object, error) {
	return objectsAt(source, doc, fields, 0)
}

func objectsAt(source string, doc int, fields map[string]any, depth int) ([]Object, error) {
	obj, err := objectOf(source, doc, fields)
	if err != nil {
		return nil, err
	}
	if !listEnvelope(obj.APIVersion, obj.Kind) || fields["items"] == nil {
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
		got, err := objectsAt(source, doc, m, depth+1)
		if err != nil {
			return nil, err
		}
		objs = append(objs, got...)
	}
	return objs, nil
}

// listEnvelope is true when an apiVersion and kind name a Kubernetes list
// envelope, by API identity: the generic v1 List, or a typed list (PodList,
// DeploymentList) of a group Kubernetes itself serves. A kind of any other
// group that ends in List, such as an example.com/v1 AllowList, is an
// ordinary custom resource and is assessed as one object.
func listEnvelope(apiVersion, kind string) bool {
	if !strings.HasSuffix(kind, "List") {
		return false
	}
	group := ""
	if i := strings.LastIndex(apiVersion, "/"); i >= 0 {
		group = apiVersion[:i]
	}
	if group == "" {
		return true
	}
	return !strings.Contains(group, ".") || strings.HasSuffix(group, ".k8s.io")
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
