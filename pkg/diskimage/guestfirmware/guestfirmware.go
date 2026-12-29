// Package guestfirmware builds, checks and keys the firmware of a confidential
// node (build/docker/guest-firmware-builder): edk2 at a pinned commit with a
// platform description that starts one unified kernel image, by its hash and
// its signature, or stops.
//
// Like its siblings under pkg/diskimage it owns the cache key that ties an
// output to its inputs, the container invocation (through the runner seam) and
// the verification of what came back. The built file has no keys; WithKeys
// writes the fleet's into its variable store.
package guestfirmware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/artifacts"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/runner"
)

const (
	// DefaultCacheVolume is the docker volume holding the source archives; it
	// is the CACHE_VOLUME default of the builder Makefile, so `make` and this
	// package share one cache.
	DefaultCacheVolume = "trusted-platform-guest-firmware-src"
	// Hint is the command that produces the firmware.
	Hint = "run `make guest-firmware-build`"
	// FileName is the firmware file in the output directory.
	FileName = "GUEST_SEV.fd"
	// ManifestName is the file the builder writes beside it.
	ManifestName = "manifest.json"

	imageName = "trusted-platform-guest-firmware-builder"
)

// Source is one upstream source: a commit, and the SHA-256 of its archive.
type Source struct {
	Commit string
	SHA256 string
}

// Sources are the upstream sources of the firmware. OpenSSL and Brotli are the
// submodules the edk2 commit names, at the commits it names.
type Sources struct {
	EDK2    Source
	OpenSSL Source
	Brotli  Source
}

// DefaultSources is edk2-stable202511. The builder Makefile carries the same
// values and TestPinsMatchBuilderMakefile keeps them equal.
func DefaultSources() Sources {
	return Sources{
		EDK2: Source{
			Commit: "46548b1adac82211d8d11da12dd914f41e7aa775",
			SHA256: "6e72019ddb0b8f716648db43186ef7beccae3a07743264c1b5e583bec82b4bc9",
		},
		OpenSSL: Source{
			Commit: "aea7aaf2abb04789f5868cbabec406ea43aa84bf",
			SHA256: "0db2c5888e78b3ee10df5991c9bd049a2ca0eb693b3c44a05f3078a90add349a",
		},
		Brotli: Source{
			Commit: "e230f474b87134e8c6c85b630084c612057f253e",
			SHA256: "a9ba3940267de5dd73581a47c2e81b3eb1e1df6a704138c599020d66f3677a92",
		},
	}
}

type namedSource struct {
	name string
	Source
}

func (s Sources) list() []namedSource {
	return []namedSource{{"edk2", s.EDK2}, {"openssl", s.OpenSSL}, {"brotli", s.Brotli}}
}

// check refuses a source without a full commit and a SHA-256. A branch, a tag
// or a short commit can come to mean other bytes.
func (s Sources) check() error {
	for _, src := range s.list() {
		if !isHex(src.Commit, 40) {
			return &UnpinnedSourceError{Source: src.name, Reason: "the commit is not 40 hex digits"}
		}
		if !isHex(src.SHA256, 2*sha256.Size) {
			return &UnpinnedSourceError{Source: src.name, Reason: "the sha256 is not 64 hex digits"}
		}
	}
	return nil
}

// isHex reports whether s is n lower-case hex digits, the form sha256sum and
// git print.
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// configInputs are the builder inputs, relative to the builder directory, in
// the order the cache key hashes them.
var configInputs = []string{
	"platform/GuestSev.dsc",
	"platform/GuestSev.fdf",
	"platform/UkiLoadImageLib/UkiLoadImageLib.inf",
	"platform/UkiLoadImageLib/UkiLoadImageLib.c",
	"build-guest-firmware.sh",
	"Dockerfile",
}

// Manifest is build/docker/guest-firmware-builder/output/manifest.json.
type Manifest struct {
	CacheKey      string `json:"cache_key"`
	EDK2Commit    string `json:"edk2_commit"`
	EDK2SHA256    string `json:"edk2_sha256"`
	OpenSSLCommit string `json:"openssl_commit"`
	BrotliCommit  string `json:"brotli_commit"`
	// SHA256 is the digest of the firmware file.
	SHA256 string `json:"sha256"`
}

// Artifacts is the verified build output.
type Artifacts struct {
	// Firmware is the path of the firmware file, without keys.
	Firmware string
	// SHA256 is its digest.
	SHA256 string
}

// Options configures Build.
type Options struct {
	// Runner runs docker; nil means runner.Exec.
	Runner runner.Runner
	// Runtime is the container runtime binary (default docker).
	Runtime string
	// BuilderDir is build/docker/guest-firmware-builder.
	BuilderDir string
	// OutputDir receives the firmware (default <BuilderDir>/output).
	OutputDir string
	// CacheVolume is the named docker volume that caches the source archives
	// between builds; empty means DefaultCacheVolume.
	CacheVolume string
	// Sources pin the build; the zero value means DefaultSources. A set with
	// one value left out is refused, not completed.
	Sources Sources
	// Image is the builder image tag.
	Image string
}

func (o *Options) withDefaults() Options {
	out := *o
	if out.Runner == nil {
		out.Runner = runner.Exec
	}
	if out.Runtime == "" {
		out.Runtime = "docker"
	}
	if out.OutputDir == "" {
		out.OutputDir = filepath.Join(out.BuilderDir, "output")
	}
	if out.CacheVolume == "" {
		out.CacheVolume = DefaultCacheVolume
	}
	if out.Sources == (Sources{}) {
		out.Sources = DefaultSources()
	}
	if out.Image == "" {
		out.Image = imageName + ":" + out.Sources.EDK2.Commit
	}
	return out
}

// CacheKey derives the key that identifies a build by its inputs. It is
// byte-for-byte the value `make cache-key` prints in the builder directory:
// "guest-firmware", then "<name> <commit> <sha256>" of each source, then the
// hex sha256 of each input in configInputs order, one per line, hashed with
// sha256.
func CacheKey(builderDir string, sources Sources) (string, error) {
	if err := sources.check(); err != nil {
		return "", err
	}
	lines := "guest-firmware\n"
	for _, src := range sources.list() {
		lines += src.name + " " + src.Commit + " " + src.SHA256 + "\n"
	}
	for _, rel := range configInputs {
		path := filepath.Join(builderDir, rel)
		sum, err := artifacts.FileSHA256(path)
		if err != nil {
			return "", &InputError{Path: path, Err: err}
		}
		lines += sum + "\n"
	}
	h := sha256.New()
	if _, err := io.WriteString(h, lines); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Build produces the firmware unless the output directory already holds one of
// exactly these inputs, then verifies and returns it. It refuses a source that
// is not pinned before it runs anything.
func Build(ctx context.Context, opts Options) (*Artifacts, error) {
	o := opts.withDefaults()
	key, err := CacheKey(o.BuilderDir, o.Sources)
	if err != nil {
		return nil, err
	}
	if art, err := Locate(o.OutputDir, key); err == nil {
		return art, nil
	}
	if _, err := o.Runner(ctx, o.Runtime, "build", "-t", o.Image, o.BuilderDir); err != nil {
		return nil, &BuildError{Step: "building the builder image", Err: err}
	}
	if err := os.MkdirAll(o.OutputDir, 0o755); err != nil {
		return nil, &BuildError{Step: "creating the output directory", Err: err}
	}
	// The firmware comes out with cp, not a bind mount: the daemon may not
	// share this process's filesystem (CI job container).
	container := runner.Container{
		Image: o.Image,
		CreateArgs: []string{
			"-v", o.CacheVolume + ":/build/src",
			"-e", "EDK2_COMMIT=" + o.Sources.EDK2.Commit,
			"-e", "EDK2_SHA256=" + o.Sources.EDK2.SHA256,
			"-e", "OPENSSL_COMMIT=" + o.Sources.OpenSSL.Commit,
			"-e", "OPENSSL_SHA256=" + o.Sources.OpenSSL.SHA256,
			"-e", "BROTLI_COMMIT=" + o.Sources.Brotli.Commit,
			"-e", "BROTLI_SHA256=" + o.Sources.Brotli.SHA256,
			"-e", "GUEST_FIRMWARE_CACHE_KEY=" + key,
		},
		Out: []runner.Copy{{Host: artifacts.AbsPath(o.OutputDir), Container: "/output"}},
	}
	if err := container.Run(ctx, o.Runner, o.Runtime); err != nil {
		return nil, &BuildError{Step: "running the builder", Err: err}
	}
	return Locate(o.OutputDir, key)
}

// ReadManifest parses <outputDir>/manifest.json.
func ReadManifest(outputDir string) (*Manifest, error) {
	path := filepath.Join(outputDir, ManifestName)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &ManifestError{Path: path, Err: err}
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, &ManifestError{Path: path, Err: err}
	}
	if m.CacheKey == "" || m.SHA256 == "" {
		return nil, &ManifestError{Path: path, Err: errors.New("cache_key and sha256 are required")}
	}
	return &m, nil
}

// Locate returns the firmware in outputDir if it was built from the inputs of
// cacheKey and is the file its manifest names.
func Locate(outputDir, cacheKey string) (*Artifacts, error) {
	manifest, err := ReadManifest(outputDir)
	if err != nil {
		return nil, err
	}
	if manifest.CacheKey != cacheKey {
		return nil, &ManifestError{Path: filepath.Join(outputDir, ManifestName),
			Err: errors.New("cache key " + manifest.CacheKey + " does not match the inputs (" + cacheKey + ")")}
	}
	path := filepath.Join(outputDir, FileName)
	sum, err := artifacts.FileSHA256(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, &artifacts.MissingError{Path: path, Hint: Hint}
	}
	if err != nil {
		return nil, &ReadError{Path: path, Err: err}
	}
	if sum != manifest.SHA256 {
		return nil, &artifacts.ChecksumMismatchError{Path: path, Reason: "sha256 " + sum + ", manifest " + manifest.SHA256}
	}
	return &Artifacts{Firmware: path, SHA256: sum}, nil
}
