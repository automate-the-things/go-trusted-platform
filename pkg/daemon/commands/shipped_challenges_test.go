package commands

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestShippedConfigurations_ChallengeListsBuild holds every shipped
// configuration to what this build serves: each web service's ACME challenge
// list passes the start-up preflight, also where ACME is not enabled, so
// that enabling it is enough.
func TestShippedConfigurations_ChallengeListsBuild(t *testing.T) {
	noDeviceAttestVerifier(t)
	repo := filepath.Join("..", "..", "..")

	var files, lists int
	for _, root := range []string{"configs/platform", "build/integration"} {
		err := filepath.WalkDir(filepath.Join(repo, root), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if ext := filepath.Ext(path); d.IsDir() || (ext != ".yaml" && ext != ".yml") {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(repo, path)
			if err != nil {
				return err
			}
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(bytes.NewReader(raw)), rel)
			if !v.IsSet("webservices") {
				return nil
			}
			files++
			t.Run(filepath.ToSlash(rel), func(t *testing.T) {
				var webServices []*v1.Config
				require.NoError(t, v.UnmarshalKey("webservices", &webServices, config.DecodeHook()))
				for i, ws := range webServices {
					if ws == nil || ws.ACME == nil {
						continue
					}
					if len(ws.ACME.Challenges) > 0 {
						lists++
					}
					ws.ACME.Enabled = true
					maps, err := acmeChallengeMaps([]*v1.Config{ws}, nil, nil)
					if !assert.NoError(t, err, "webservices[%d]", i) {
						continue
					}
					require.Len(t, maps, 1)
					for _, challenges := range maps {
						assert.ElementsMatch(t, ws.ACME.Challenges, challengeKeys(challenges), "webservices[%d]", i)
					}
				}
			})
			return nil
		})
		require.NoError(t, err, root)
	}
	require.NotZero(t, files, "no shipped configuration has a webservices section")
	require.NotZero(t, lists, "no shipped configuration has an ACME challenge list")
}
