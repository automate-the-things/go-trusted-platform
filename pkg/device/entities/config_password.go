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

package entities

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	configKeyBMC      = "bmc"
	configKeyPassword = "password"
	configKeyAddress  = "address"
	configKeyUsername = "username"
	configMergeKey    = "<<"
	configYAMLIndent  = 2
)

// RedactConfigPassword returns the platform configuration as a reply shows it:
// with an empty bmc.password. A configuration that holds no such password is
// returned as it is. One that cannot be read as YAML is left out, because
// nothing tells whether it holds one. The argument is not changed.
func RedactConfigPassword(config []byte) []byte {
	docs, err := parseConfig(config)
	if err != nil {
		return nil
	}
	found := false
	for _, doc := range docs {
		for _, password := range bmcFields(doc, configKeyPassword) {
			if !emptyNode(password) {
				setNode(password, "")
				found = true
			}
		}
	}
	if !found {
		return config
	}
	return renderConfig(docs)
}

// KeepConfigPassword returns update with the bmc.password of stored when
// update shows an empty one for the same account of the same controller, which
// is how a reply shows it. Any other update is returned as it is; one without
// the password key removes the password.
func KeepConfigPassword(update, stored []byte) []byte {
	if bytes.Equal(update, stored) {
		return update
	}
	updateDocs, err := parseConfig(update)
	if err != nil {
		return update
	}
	storedDocs, err := parseConfig(stored)
	if err != nil || len(storedDocs) != len(updateDocs) {
		return update
	}
	kept := false
	for i, doc := range updateDocs {
		password := firstValue(storedDocs[i], configKeyPassword)
		if password == "" ||
			firstValue(doc, configKeyAddress) != firstValue(storedDocs[i], configKeyAddress) ||
			firstValue(doc, configKeyUsername) != firstValue(storedDocs[i], configKeyUsername) {
			continue
		}
		for _, node := range bmcFields(doc, configKeyPassword) {
			if emptyNode(node) {
				setNode(node, password)
				kept = true
			}
		}
	}
	if !kept {
		return update
	}
	if rendered := renderConfig(updateDocs); rendered != nil {
		return rendered
	}
	return update
}

// parseConfig reads every document of a YAML stream.
func parseConfig(config []byte) ([]*yaml.Node, error) {
	var docs []*yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(config))
	for {
		doc := new(yaml.Node)
		err := decoder.Decode(doc)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, err
		}
		docs = append(docs, doc)
	}
}

// renderConfig writes the documents back, nil when they cannot be written.
func renderConfig(docs []*yaml.Node) []byte {
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(configYAMLIndent)
	for _, doc := range docs {
		if err := encoder.Encode(doc); err != nil {
			return nil
		}
	}
	if err := encoder.Close(); err != nil {
		return nil
	}
	return out.Bytes()
}

// bmcFields returns the value nodes of the named field of the top-level bmc
// block, also when the document writes it as one dotted key. Keys match in any
// case, as the configuration loader matches them.
func bmcFields(doc *yaml.Node, field string) []*yaml.Node {
	root := doc
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	fields := mappingValues(root, configKeyBMC+"."+field, nil)
	for _, block := range mappingValues(root, configKeyBMC, nil) {
		fields = append(fields, mappingValues(block, field, nil)...)
	}
	return fields
}

// mappingValues returns the values a mapping holds under key, its own and the
// ones it merges in. Aliases are followed to the node they name; seen holds the
// mappings already visited, so a mapping that merges itself ends.
func mappingValues(node *yaml.Node, key string, seen []*yaml.Node) []*yaml.Node {
	node = followAlias(node)
	for _, visited := range seen {
		if visited == node {
			return nil
		}
	}
	seen = append(seen, node)
	if node.Kind != yaml.MappingNode {
		return nil
	}
	var values []*yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		name, value := followAlias(node.Content[i]).Value, followAlias(node.Content[i+1])
		switch {
		case strings.EqualFold(name, key):
			values = append(values, value)
		case name == configMergeKey && value.Kind == yaml.SequenceNode:
			for _, merged := range value.Content {
				values = append(values, mappingValues(merged, key, seen)...)
			}
		case name == configMergeKey:
			values = append(values, mappingValues(value, key, seen)...)
		}
	}
	return values
}

// followAlias returns the node an alias names, or node itself.
func followAlias(node *yaml.Node) *yaml.Node {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		return node.Alias
	}
	return node
}

// emptyNode reports whether a value node holds nothing.
func emptyNode(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && (node.Value == "" || node.ShortTag() == "!!null")
}

// setNode makes node the quoted string value. Its anchor stays, so the aliases
// that name it still resolve.
func setNode(node *yaml.Node, value string) {
	node.Kind, node.Tag, node.Style = yaml.ScalarNode, "!!str", yaml.DoubleQuotedStyle
	node.Value, node.Content = value, nil
}

// firstValue returns the first non-empty text of the named bmc field.
func firstValue(doc *yaml.Node, field string) string {
	for _, node := range bmcFields(doc, field) {
		if node.Kind == yaml.ScalarNode && !emptyNode(node) {
			return node.Value
		}
	}
	return ""
}
