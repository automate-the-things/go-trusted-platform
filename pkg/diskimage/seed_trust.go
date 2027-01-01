package diskimage

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const (
	// mediaConfigsDir is the directory of the platform config on the media.
	mediaConfigsDir = "configs"
	// mediaSeedTrustKeyName is the seed trust key file beside it.
	mediaSeedTrustKeyName = "seed-trust.pem"
	// containerSeedTrustKey is that file as the installer reads it.
	containerSeedTrustKey = containerMediaMount + "/" + mediaConfigsDir + "/" + mediaSeedTrustKeyName
	// seedTrustKeySetting is the platform config's key for the file's path
	// (app.App.SeedTrustKey).
	seedTrustKeySetting = "seed-trust-key"
)

// errPlatformConfigNotMapping is a baked platform config without top-level
// settings.
var errPlatformConfigNotMapping = &configError{"the baked platform config is not a YAML mapping"}

// stageSeedTrustKey puts the public keys onto the staged media and names
// their file, as the assemble container sees it, in the baked platform
// config. The file is written from the parsed keys, so nothing else that the
// operator's file may hold reaches the media.
func stageSeedTrustKey(mediaDir string, spkis [][]byte) error {
	var file bytes.Buffer
	for _, spki := range spkis {
		if err := pem.Encode(&file, &pem.Block{Type: "PUBLIC KEY", Bytes: spki}); err != nil {
			return err
		}
	}
	configs := filepath.Join(mediaDir, mediaConfigsDir)
	if err := os.WriteFile(filepath.Join(configs, mediaSeedTrustKeyName), file.Bytes(), 0o644); err != nil {
		return err
	}

	baked := filepath.Join(configs, bakedPlatformConfigName)
	data, err := os.ReadFile(baked)
	if err != nil {
		return err
	}
	data, err = setTopLevel(data, seedTrustKeySetting, containerSeedTrustKey)
	if err != nil {
		return err
	}
	return os.WriteFile(baked, data, 0o644)
}

// setTopLevel sets a top-level string of a YAML mapping and leaves every
// other setting as it is.
func setTopLevel(document []byte, key, value string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(document, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errPlatformConfigNotMapping
	}
	root := doc.Content[0]
	scalar := func(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == key {
			root.Content[i+1] = scalar(value)
			return yaml.Marshal(&doc)
		}
	}
	root.Content = append(root.Content, scalar(key), scalar(value))
	return yaml.Marshal(&doc)
}
