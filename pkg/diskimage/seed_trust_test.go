package diskimage

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/diskimagetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/measure/measuretest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/seedtrust"
)

// newSeedTrustKey is a new public key: its DER and its PEM block.
func newSeedTrustKey(t *testing.T) (spki, block []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if spki, err = x509.MarshalPKIXPublicKey(&key.PublicKey); err != nil {
		t.Fatal(err)
	}
	return spki, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
}

// seedTrustUKI is a UKI whose command line pins the keys, as the installer
// writes it (installer.seedTrustParam).
func seedTrustUKI(t *testing.T, spkis ...[]byte) []byte {
	t.Helper()
	pin := make(seedtrust.Pin, len(spkis))
	for i, spki := range spkis {
		var err error
		if pin[i], err = seedtrust.DigestOfSPKI(crypto.SHA384, spki); err != nil {
			t.Fatal(err)
		}
	}
	return measuretest.UKI("root=/dev/mapper/root ro " + pin.Arg())
}

// installerSeedTrustKeys are the keys an installer that reads the staged
// media finds through the baked platform config.
func installerSeedTrustKeys(t *testing.T, mediaDir string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(mediaDir, mediaConfigsDir, bakedPlatformConfigName))
	if err != nil {
		t.Fatal(err)
	}
	var platform app.App
	if err := config.DecodeYAML(data, &platform); err != nil {
		t.Fatal(err)
	}
	rel, ok := strings.CutPrefix(platform.SeedTrustKey, containerMediaMount+"/")
	if !ok {
		t.Fatalf("the baked platform config names %q, want a file under %s", platform.SeedTrustKey, containerMediaMount)
	}
	spkis, err := seedtrust.ReadKeyFile(filepath.Join(mediaDir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return spkis
}

// TestMeasureImageCarriesSeedTrustKey: the PCR 9 the manifest of an image
// built with SeedTrustKey carries is the one of that key, for one key and for
// the two of a hybrid.
func TestMeasureImageCarriesSeedTrustKey(t *testing.T) {
	first, firstPEM := newSeedTrustKey(t)
	second, secondPEM := newSeedTrustKey(t)
	banks := []crypto.Hash{crypto.SHA256, crypto.SHA384}

	for _, tc := range []struct {
		name string
		file []byte
		want [][]byte
	}{
		{"one key", firstPEM, [][]byte{first}},
		{"hybrid", append(bytes.Clone(firstPEM), secondPEM...), [][]byte{first, second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &diskimagetest.Runner{}
			cfg := buildConfigForTest(t, "qemu-virt", rec)
			cfg.SeedTrustKey = filepath.Join(t.TempDir(), "seed.pem")
			if err := os.WriteFile(cfg.SeedTrustKey, tc.file, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := Create(context.Background(), cfg)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			if cp := rec.Joined()[2]; !strings.HasPrefix(cp, "docker cp "+res.MediaDir+"/. ") || !strings.HasSuffix(cp, ":"+containerMediaMount) {
				t.Fatalf("the media is not what the container gets: %q", cp)
			}

			// The installer in the container is a stand-in, so its UKI is
			// made here from the keys it finds on the media.
			ukiData := seedTrustUKI(t, installerSeedTrustKeys(t, res.MediaDir)...)
			staged, image, esp := measuredStaging(t, testOwnerGUID, ukiData)
			got, unmeasured, err := (&BuildConfig{Runner: esp.run, MeasurementBanks: banks}).measureImage(context.Background(), image, staged)
			if err != nil || unmeasured != "" {
				t.Fatalf("measureImage: %v (unmeasured %q)", err, unmeasured)
			}
			want := predicted(t, staged, testOwnerGUID, seedTrustUKI(t, tc.want...), banks...)
			none := predicted(t, staged, testOwnerGUID, measuretest.UKI("root=/dev/mapper/root ro"), banks...)
			for i := range banks {
				if !bytes.Equal(got[i].PCRs[9], want[i].PCRs[9]) {
					t.Errorf("%v PCR 9 = %x, want the key's %x", banks[i], got[i].PCRs[9], want[i].PCRs[9])
				}
				if bytes.Equal(got[i].PCRs[9], none[i].PCRs[9]) {
					t.Errorf("%v PCR 9 does not depend on the key", banks[i])
				}
			}
		})
	}
}

// TestCreateRefusesUnusableSeedTrustKey: Create reads the key file before it
// stages or runs anything.
func TestCreateRefusesUnusableSeedTrustKey(t *testing.T) {
	rec := &diskimagetest.Runner{}
	cfg := buildConfigForTest(t, "qemu-virt", rec)
	cfg.SeedTrustKey = filepath.Join(t.TempDir(), "seed.pem")
	if err := os.WriteFile(cfg.SeedTrustKey, []byte("no key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Create(context.Background(), cfg)
	var stage *StageError
	var file *seedtrust.KeyFileError
	if !errors.As(err, &stage) || stage.Step != "configuration" || !errors.As(err, &file) || file.Path != cfg.SeedTrustKey {
		t.Fatalf("Create = %v, want a configuration error that names %s", err, cfg.SeedTrustKey)
	}
	if len(rec.Calls) != 0 {
		t.Errorf("the refused build ran %v", rec.Joined())
	}
	if _, err := os.Stat(filepath.Join(cfg.ISO.WorkDir, MediaDirName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused build staged media: %v", err)
	}
}

// TestSetTopLevel: the setting is added or replaced and every other one is
// left as it is.
func TestSetTopLevel(t *testing.T) {
	for name, document := range map[string]string{
		"added":    "os:\n  architecture: aarch64\nmode: \"0600\"\n",
		"replaced": "seed-trust-key: /host/seed.pem\nos:\n  architecture: aarch64\nmode: \"0600\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			out, err := setTopLevel([]byte(document), seedTrustKeySetting, containerSeedTrustKey)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := config.DecodeYAML(out, &got); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{"os": map[string]any{"architecture": "aarch64"}, "mode": "0600", seedTrustKeySetting: containerSeedTrustKey}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
	for name, document := range map[string]string{"empty": "", "list": "- a\n"} {
		if _, err := setTopLevel([]byte(document), seedTrustKeySetting, containerSeedTrustKey); !errors.Is(err, errPlatformConfigNotMapping) {
			t.Errorf("%s: %v, want errPlatformConfigNotMapping", name, err)
		}
	}
}
