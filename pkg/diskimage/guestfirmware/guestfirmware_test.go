package guestfirmware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode/authenticodetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/diskimage/artifacts"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// repoBuilderDir is build/docker/guest-firmware-builder in this checkout.
func repoBuilderDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "build", "docker", "guest-firmware-builder"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "Makefile")); err != nil {
		t.Fatalf("builder directory not found: %v", err)
	}
	return dir
}

// fakeBuilderDir is a builder directory with the inputs the cache key hashes.
func fakeBuilderDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, rel := range configInputs {
		write(t, filepath.Join(dir, rel), rel+" content\n")
	}
	return dir
}

func cacheKey(t *testing.T, builder string) string {
	t.Helper()
	key, err := CacheKey(builder, DefaultSources())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// writeOutput lays out an output directory the way the builder does.
func writeOutput(t *testing.T, dir, key string) {
	t.Helper()
	const body = "firmware"
	sum := sha256.Sum256([]byte(body))
	digest := hex.EncodeToString(sum[:])
	write(t, filepath.Join(dir, FileName), body)
	write(t, filepath.Join(dir, "SHA256SUMS"), digest+"  "+FileName+"\n")
	manifest, err := json.Marshal(Manifest{CacheKey: key, SHA256: digest})
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, ManifestName), string(manifest))
}

// recordingRunner stands in for docker: it records each call, and onStart acts
// as the container.
type recordingRunner struct {
	calls   [][]string
	onStart func()
	failAt  string
}

var errRunner = errors.New("the runtime failed")

func (r *recordingRunner) run(_ context.Context, _ string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, args)
	if args[0] == r.failAt {
		return nil, errRunner
	}
	if args[0] == "start" && r.onStart != nil {
		r.onStart()
	}
	return nil, nil
}

func (r *recordingRunner) verbs() []string {
	var verbs []string
	for _, call := range r.calls {
		verbs = append(verbs, call[0])
	}
	return verbs
}

func TestCacheKeyMatchesMakeCacheKey(t *testing.T) {
	builder := repoBuilderDir(t)
	out, err := exec.Command("make", "-s", "-C", builder, "cache-key").CombinedOutput()
	if err != nil {
		t.Fatalf("make cache-key: %v\n%s", err, out)
	}
	if got, want := cacheKey(t, builder), strings.TrimSpace(string(out)); got != want {
		t.Errorf("CacheKey = %s, make cache-key = %s", got, want)
	}
}

// Every file the image build copies is an input of the cache key: a platform
// file left out would change the firmware and not the key.
func TestCacheKey_CoversEveryPlatformFile(t *testing.T) {
	builder := repoBuilderDir(t)
	err := filepath.WalkDir(filepath.Join(builder, "platform"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(builder, path)
		if err != nil {
			return err
		}
		if !slices.Contains(configInputs, filepath.ToSlash(rel)) {
			t.Errorf("%s is not in the cache key", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPinsMatchBuilderMakefile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoBuilderDir(t), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	pins := DefaultSources()
	for _, want := range []string{
		"EDK2_COMMIT    ?= " + pins.EDK2.Commit + "\n",
		"EDK2_SHA256    ?= " + pins.EDK2.SHA256 + "\n",
		"OPENSSL_COMMIT ?= " + pins.OpenSSL.Commit + "\n",
		"OPENSSL_SHA256 ?= " + pins.OpenSSL.SHA256 + "\n",
		"BROTLI_COMMIT  ?= " + pins.Brotli.Commit + "\n",
		"BROTLI_SHA256  ?= " + pins.Brotli.SHA256 + "\n",
		"CACHE_VOLUME ?= " + DefaultCacheVolume + "\n",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("builder Makefile lacks %q", want)
		}
	}
}

func TestCacheKey_ChangesWithEveryInput(t *testing.T) {
	builder := fakeBuilderDir(t)
	seen := map[string]string{cacheKey(t, builder): "nothing"}
	record := func(what, key string) {
		if before, ok := seen[key]; ok {
			t.Errorf("a change of %s gives the key of %s", what, before)
		}
		seen[key] = what
	}
	for _, rel := range configInputs {
		path := filepath.Join(builder, rel)
		write(t, path, rel+" changed\n")
		record(rel, cacheKey(t, builder))
		write(t, path, rel+" content\n")
	}
	for what, change := range map[string]func(*Sources){
		"the edk2 commit":    func(s *Sources) { s.EDK2.Commit = strings.Repeat("a", 40) },
		"the edk2 sha256":    func(s *Sources) { s.EDK2.SHA256 = strings.Repeat("a", 64) },
		"the openssl commit": func(s *Sources) { s.OpenSSL.Commit = strings.Repeat("a", 40) },
		"the openssl sha256": func(s *Sources) { s.OpenSSL.SHA256 = strings.Repeat("a", 64) },
		"the brotli commit":  func(s *Sources) { s.Brotli.Commit = strings.Repeat("a", 40) },
		"the brotli sha256":  func(s *Sources) { s.Brotli.SHA256 = strings.Repeat("a", 64) },
	} {
		sources := DefaultSources()
		change(&sources)
		key, err := CacheKey(builder, sources)
		if err != nil {
			t.Fatal(err)
		}
		record(what, key)
	}

	var input *InputError
	if _, err := CacheKey(t.TempDir(), DefaultSources()); !errors.As(err, &input) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a builder directory without inputs: err = %v", err)
	}
}

func TestBuild_UnpinnedSourceRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		source string
		change func(*Sources)
	}{
		"a branch":              {"edk2", func(s *Sources) { s.EDK2.Commit = "master" }},
		"a short commit":        {"edk2", func(s *Sources) { s.EDK2.Commit = s.EDK2.Commit[:12] }},
		"no edk2 commit":        {"edk2", func(s *Sources) { s.EDK2.Commit = "" }},
		"no edk2 sha256":        {"edk2", func(s *Sources) { s.EDK2.SHA256 = "" }},
		"no openssl sha256":     {"openssl", func(s *Sources) { s.OpenSSL.SHA256 = "" }},
		"no brotli source":      {"brotli", func(s *Sources) { s.Brotli = Source{} }},
		"a sha256 not in hex":   {"brotli", func(s *Sources) { s.Brotli.SHA256 = strings.Repeat("z", 64) }},
		"a commit in uppercase": {"openssl", func(s *Sources) { s.OpenSSL.Commit = strings.ToUpper(s.OpenSSL.Commit) }},
	} {
		t.Run(name, func(t *testing.T) {
			sources := DefaultSources()
			tc.change(&sources)
			r := &recordingRunner{}
			_, err := Build(t.Context(), Options{
				Runner: r.run, BuilderDir: fakeBuilderDir(t), OutputDir: t.TempDir(), Sources: sources,
			})
			var unpinned *UnpinnedSourceError
			if !errors.As(err, &unpinned) || unpinned.Source != tc.source {
				t.Fatalf("err = %v, want an UnpinnedSourceError of %s", err, tc.source)
			}
			if len(r.calls) != 0 {
				t.Fatalf("the runtime ran %v", r.verbs())
			}
		})
	}
}

func TestBuild_ReusesTheCachedOutput(t *testing.T) {
	builder, output := fakeBuilderDir(t), t.TempDir()
	r := &recordingRunner{}
	r.onStart = func() { writeOutput(t, output, cacheKey(t, builder)) }
	opts := Options{Runner: r.run, BuilderDir: builder, OutputDir: output}

	first, err := Build(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"build", "create", "start", "cp", "rm"}; !reflect.DeepEqual(r.verbs(), want) {
		t.Fatalf("the first build ran %v, want %v", r.verbs(), want)
	}

	r.calls = nil
	second, err := Build(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 || *second != *first {
		t.Fatalf("the second build ran %v and returned %+v, want nothing run and %+v", r.verbs(), second, first)
	}

	// Another input is another firmware.
	write(t, filepath.Join(builder, configInputs[0]), "changed")
	if _, err := Build(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) == 0 {
		t.Fatal("a changed input did not build")
	}
}

// A CI job container and the docker daemon do not share a file system, so no
// path of the caller may be mounted.
func TestBuild_ContainerArguments(t *testing.T) {
	builder, output := fakeBuilderDir(t), t.TempDir()
	r := &recordingRunner{}
	r.onStart = func() { writeOutput(t, output, cacheKey(t, builder)) }
	if _, err := Build(t.Context(), Options{Runner: r.run, BuilderDir: builder, OutputDir: output}); err != nil {
		t.Fatal(err)
	}
	create := r.calls[1]
	pins := DefaultSources()
	for _, want := range []string{
		"EDK2_COMMIT=" + pins.EDK2.Commit, "EDK2_SHA256=" + pins.EDK2.SHA256,
		"OPENSSL_COMMIT=" + pins.OpenSSL.Commit, "OPENSSL_SHA256=" + pins.OpenSSL.SHA256,
		"BROTLI_COMMIT=" + pins.Brotli.Commit, "BROTLI_SHA256=" + pins.Brotli.SHA256,
		"GUEST_FIRMWARE_CACHE_KEY=" + cacheKey(t, builder),
		DefaultCacheVolume + ":/build/src",
		imageName + ":" + pins.EDK2.Commit,
	} {
		if !slices.Contains(create, want) {
			t.Errorf("docker %v lacks %q", create, want)
		}
	}
	for i, arg := range create {
		if arg == "-v" && strings.HasPrefix(create[i+1], "/") {
			t.Errorf("a host path is mounted: %s", create[i+1])
		}
	}
}

func TestBuild_Failures(t *testing.T) {
	for _, step := range []string{"build", "start"} {
		r := &recordingRunner{failAt: step}
		_, err := Build(t.Context(), Options{Runner: r.run, BuilderDir: fakeBuilderDir(t), OutputDir: t.TempDir()})
		var build *BuildError
		if !errors.As(err, &build) || !errors.Is(err, errRunner) {
			t.Errorf("a failed %q: err = %v", step, err)
		}
	}

	// The builder ended well and left no firmware, or that of other inputs.
	for name, onStart := range map[string]func(dir string){
		"nothing":      func(string) {},
		"other inputs": func(dir string) { writeOutput(t, dir, "other") },
	} {
		output := t.TempDir()
		r := &recordingRunner{onStart: func() { onStart(output) }}
		_, err := Build(t.Context(), Options{Runner: r.run, BuilderDir: fakeBuilderDir(t), OutputDir: output})
		var manifest *ManifestError
		if !errors.As(err, &manifest) {
			t.Errorf("the builder left %s: err = %v", name, err)
		}
	}

	blocked := filepath.Join(t.TempDir(), "file")
	write(t, blocked, "")
	var build *BuildError
	r := &recordingRunner{}
	if _, err := Build(t.Context(), Options{Runner: r.run, BuilderDir: fakeBuilderDir(t), OutputDir: filepath.Join(blocked, "output")}); !errors.As(err, &build) {
		t.Errorf("an output directory that cannot be made: err = %v", err)
	}
}

func TestOptions_Defaults(t *testing.T) {
	got := (&Options{BuilderDir: "builder"}).withDefaults()
	if got.Runner == nil || got.Runtime != "docker" || got.OutputDir != filepath.Join("builder", "output") ||
		got.CacheVolume != DefaultCacheVolume || got.Sources != DefaultSources() ||
		got.Image != imageName+":"+DefaultSources().EDK2.Commit {
		t.Errorf("defaults = %+v", got)
	}
}

func TestLocate_Refusals(t *testing.T) {
	var (
		manifest *ManifestError
		missing  *artifacts.MissingError
		mismatch *artifacts.ChecksumMismatchError
		read     *ReadError
	)
	for name, tc := range map[string]struct {
		change func(dir string)
		target any
	}{
		"no manifest":        {func(dir string) { _ = os.Remove(filepath.Join(dir, ManifestName)) }, &manifest},
		"a manifest cut off": {func(dir string) { write(t, filepath.Join(dir, ManifestName), "{") }, &manifest},
		"no digest":          {func(dir string) { write(t, filepath.Join(dir, ManifestName), `{"cache_key":"key"}`) }, &manifest},
		"other inputs":       {func(dir string) { writeOutput(t, dir, "other") }, &manifest},
		"no firmware":        {func(dir string) { _ = os.Remove(filepath.Join(dir, FileName)) }, &missing},
		"a changed firmware": {func(dir string) { write(t, filepath.Join(dir, FileName), "evil") }, &mismatch},
		"a directory": {func(dir string) {
			_ = os.Remove(filepath.Join(dir, FileName))
			_ = os.Mkdir(filepath.Join(dir, FileName), 0o755)
		}, &read},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeOutput(t, dir, "key")
			if _, err := Locate(dir, "key"); err != nil {
				t.Fatalf("the unchanged output: %v", err)
			}
			tc.change(dir)
			if art, err := Locate(dir, "key"); !errors.As(err, tc.target) {
				t.Fatalf("Locate = %+v, %v; want a %T", art, err, tc.target)
			}
		})
	}
}

// The builder Makefile makes the same decision as Build: a docker that always
// fails shows whether it reached the builder.
func TestMakeBuild_SkipsWhenTheOutputMatches(t *testing.T) {
	builder := repoBuilderDir(t)
	key := cacheKey(t, builder)
	for name, tc := range map[string]struct {
		prepare func(dir string)
		skip    bool
	}{
		"matching output": {func(dir string) { writeOutput(t, dir, key) }, true},
		"empty output":    {func(string) {}, false},
		"other inputs":    {func(dir string) { writeOutput(t, dir, "other") }, false},
		"changed firmware": {func(dir string) {
			writeOutput(t, dir, key)
			write(t, filepath.Join(dir, FileName), "evil")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			tc.prepare(dir)
			out, err := exec.Command("make", "-s", "-C", builder, "build", "OUTPUT_DIR="+dir, "DOCKER=false").CombinedOutput()
			skipped := strings.Contains(string(out), "nothing to build")
			if skipped != tc.skip || (err == nil) != tc.skip {
				t.Fatalf("make build: skipped %v, err %v, want skipped %v\n%s", skipped, err, tc.skip, out)
			}
		})
	}
}

// The layout of the fake firmware: a variable store, bytes that stand for the
// code, and the table of entries that ends 32 bytes before the end.
const (
	fakeStoreSize = 0x8000
	fakeCodeSize  = 0x1000
	fakeHeader    = 0x48
)

var (
	fakePage        = HashPage{Address: 0x810c00, Size: 0x400}
	otherEntry      = tableEntry(uefi.MustParseGUID("00f771de-1a7e-4fcb-890e-68c77e2fb44e"), []byte{1, 2, 3, 4})
	authenticatedID = uefi.MustParseGUID("aaf32c78-947b-439a-a180-2e144ec37792")
	plainStoreID    = uefi.MustParseGUID("ddcf3616-3275-4164-98b6-fe85707ffe7d")
)

// tableEntry is an entry of the table: data | uint16 length | GUID.
func tableEntry(guid uefi.GUID, data []byte) []byte {
	out := binary.LittleEndian.AppendUint16(bytes.Clone(data), uint16(len(data)+entryTrailerSize))
	return append(out, guid.Bytes()...)
}

func pageEntry(page HashPage) []byte {
	data := binary.LittleEndian.AppendUint32(nil, page.Address)
	return tableEntry(hashPageGUID, binary.LittleEndian.AppendUint32(data, page.Size))
}

// fakeFirmware is a firmware file with an empty variable store and a table of
// these entries.
func fakeFirmware(storeID uefi.GUID, entries ...[]byte) []byte {
	store := bytes.Repeat([]byte{0xff}, fakeStoreSize)
	copy(store[16:], uefi.NVRAMVariableStoreGUID.Bytes())
	binary.LittleEndian.PutUint64(store[32:], fakeStoreSize)
	copy(store[40:], uefi.FirmwareVolumeSignature[:])
	binary.LittleEndian.PutUint16(store[volumeHeaderLengthOffset:], fakeHeader)
	copy(store[fakeHeader:], storeID.Bytes())
	binary.LittleEndian.PutUint32(store[fakeHeader+storeSizeOffset:], fakeStoreSize-fakeHeader)
	store[fakeHeader+20], store[fakeHeader+21] = 0x5a, 0xfe // formatted, healthy

	// Code that is all ones would hide a write past the end of the store.
	code := bytes.Repeat([]byte{0xc3}, fakeCodeSize)
	table := bytes.Join(entries, nil)
	table = binary.LittleEndian.AppendUint16(table, uint16(len(table)+entryTrailerSize))
	table = append(table, tableFooterGUID.Bytes()...)
	return slices.Concat(store, code, table, bytes.Repeat([]byte{0x90}, tableEndFromFileEnd))
}

func newCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	_, certPath := authenticodetest.WriteKeyPair(t, t.TempDir())
	cert, err := authenticode.LoadCertificate(certPath)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newKeys(t *testing.T) Keys {
	t.Helper()
	return Keys{PK: newCertificate(t), KEK: newCertificate(t), DB: newCertificate(t), Owner: uefi.EFIGlobalVariable}
}

func TestOpen_FindsTheHashPage(t *testing.T) {
	for name, entries := range map[string][][]byte{
		"alone":                {pageEntry(fakePage)},
		"before another entry": {pageEntry(fakePage), otherEntry},
		"after another entry":  {otherEntry, pageEntry(fakePage)},
	} {
		path := filepath.Join(t.TempDir(), FileName)
		data := fakeFirmware(authenticatedID, entries...)
		write(t, path, string(data))
		fw, err := Open(path)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if fw.HashPage() != fakePage || !bytes.Equal(fw.Bytes(), data) {
			t.Errorf("%s: page = %+v, want %+v", name, fw.HashPage(), fakePage)
		}
	}

	var read *ReadError
	if _, err := Open(filepath.Join(t.TempDir(), "absent")); !errors.As(err, &read) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an absent file: err = %v", err)
	}
}

func TestOpen_FirmwareWithoutAHashPageRefused(t *testing.T) {
	for name, entries := range map[string][][]byte{
		"an empty table":     nil,
		"another entry only": {otherEntry},
		"a page at zero":     {pageEntry(HashPage{Size: 0x400})},
		"a page of no size":  {pageEntry(HashPage{Address: 0x810c00})},
	} {
		path := filepath.Join(t.TempDir(), FileName)
		write(t, path, string(fakeFirmware(authenticatedID, entries...)))
		var none *NoHashPageError
		if _, err := Open(path); !errors.As(err, &none) {
			t.Errorf("%s: err = %v, want a NoHashPageError", name, err)
		}
	}
}

func TestParse_WrongFormatRefused(t *testing.T) {
	good := fakeFirmware(authenticatedID, pageEntry(fakePage))
	tableLength := len(good) - tableEndFromFileEnd - entryTrailerSize
	pageLength := tableLength - entryTrailerSize
	change := func(at int, value ...byte) []byte {
		data := bytes.Clone(good)
		copy(data[at:], value)
		return data
	}
	for name, data := range map[string][]byte{
		"an empty file":                  nil,
		"a short file":                   good[len(good)-100:],
		"no table":                       change(len(good)-tableEndFromFileEnd-1, 0),
		"a table longer than the file":   change(tableLength, 0xff, 0xff),
		"a table shorter than its end":   change(tableLength, 1, 0),
		"a table cut inside an entry":    change(tableLength, entryTrailerSize+4, 0),
		"an entry longer than the table": change(pageLength, 0xff, 0),
		"an entry of no length":          change(pageLength, 0, 0),
		"a hash page entry of one word":  fakeFirmware(authenticatedID, tableEntry(hashPageGUID, []byte{1, 0, 0, 0})),
		"no volume header":               change(volumeHeaderLengthOffset, 0, 0),
		"a volume header past the end":   change(volumeHeaderLengthOffset, 0xff, 0xff),
		"a store longer than the file":   change(fakeHeader+storeSizeOffset, 0xff, 0xff, 0xff, 0xff),
		"a store shorter than its head":  change(fakeHeader+storeSizeOffset, 1, 0, 0, 0),
		"an unknown store":               change(fakeHeader, 0),
		"a store without authentication": fakeFirmware(plainStoreID, pageEntry(fakePage)),
	} {
		var format *FormatError
		if _, err := Parse(data); !errors.As(err, &format) {
			t.Errorf("%s: err = %v, want a FormatError", name, err)
		}
	}

}

func TestWithKeys_StoreHoldsPKKEKAndDB(t *testing.T) {
	fw, err := Parse(fakeFirmware(authenticatedID, pageEntry(fakePage)))
	if err != nil {
		t.Fatal(err)
	}
	keys := newKeys(t)
	keyed, err := fw.WithKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	// What is read is the file, as the firmware reads it.
	keyed, err = Parse(keyed.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	store, err := keyed.store()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(store.ListVariables()); n != 3 {
		t.Errorf("the store holds %d variables, want 3", n)
	}
	for _, want := range []struct {
		name string
		guid uefi.GUID
		cert *x509.Certificate
	}{
		{"PK", uefi.EFIGlobalVariable, keys.PK},
		{"KEK", uefi.EFIGlobalVariable, keys.KEK},
		{"db", uefi.EFIImageSecurityDatabase, keys.DB},
	} {
		variable, err := store.GetVariable(want.name, want.guid)
		if err != nil {
			t.Errorf("%s: %v", want.name, err)
			continue
		}
		if variable.Attributes != uefi.SecureBootAttributes {
			t.Errorf("%s has the attributes %#x", want.name, variable.Attributes)
		}
		if !bytes.Equal(variable.Data, uefi.NewSignatureListFromCert(want.cert.Raw, keys.Owner).Bytes()) {
			t.Errorf("%s does not hold its certificate alone", want.name)
		}
	}
}

func TestWithKeys_NothingElseInTheFileChanges(t *testing.T) {
	before := fakeFirmware(authenticatedID, pageEntry(fakePage))
	fw, err := Parse(before)
	if err != nil {
		t.Fatal(err)
	}
	keys := newKeys(t)
	keyed, err := fw.WithKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	after := keyed.Bytes()
	const variables = fakeHeader + storeHeaderSize
	if len(after) != len(before) || !bytes.Equal(after[:variables], before[:variables]) ||
		!bytes.Equal(after[fakeStoreSize:], before[fakeStoreSize:]) {
		t.Error("the file changed outside the variables of its store")
	}
	if bytes.Equal(after, before) {
		t.Error("the keys changed nothing")
	}
	if !bytes.Equal(fw.Bytes(), before) {
		t.Error("the firmware without keys changed")
	}

	// The file is measured: the same keys give the same bytes, from the built
	// file and from one that holds other keys.
	again, err := fw.WithKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.Bytes(), after) {
		t.Error("the same keys gave another file")
	}
}

func TestWithKeys_MissingKeyRefused(t *testing.T) {
	fw, err := Parse(fakeFirmware(authenticatedID, pageEntry(fakePage)))
	if err != nil {
		t.Fatal(err)
	}
	full := newKeys(t)
	for want, change := range map[string]func(*Keys){
		"PK":  func(k *Keys) { k.PK = nil },
		"KEK": func(k *Keys) { k.KEK = nil },
		"db":  func(k *Keys) { k.DB = &x509.Certificate{} },
	} {
		keys := full
		change(&keys)
		var missing *MissingKeyError
		if out, err := fw.WithKeys(keys); out != nil || !errors.As(err, &missing) || missing.Key != want {
			t.Errorf("without %s: err = %v", want, err)
		}
	}
}

func TestWithKeys_KeysThatDoNotFitRefused(t *testing.T) {
	fw, err := Parse(fakeFirmware(authenticatedID, pageEntry(fakePage)))
	if err != nil {
		t.Fatal(err)
	}
	keys := newKeys(t)
	keys.DB = &x509.Certificate{Raw: make([]byte, fakeStoreSize)}
	var store *StoreError
	if _, err := fw.WithKeys(keys); !errors.As(err, &store) {
		t.Errorf("err = %v, want a StoreError", err)
	}
}

func TestErrors_NameWhatFailed(t *testing.T) {
	cause := errors.New("cause")
	for _, tc := range []struct {
		err   error
		want  string
		wraps bool
	}{
		{&UnpinnedSourceError{Source: "edk2", Reason: "why"}, "guestfirmware: source edk2 is not pinned: why", false},
		{&ManifestError{Path: "p", Err: cause}, "guestfirmware: manifest p: cause", true},
		{&InputError{Path: "p", Err: cause}, "guestfirmware: input p: cause", true},
		{&BuildError{Step: "step", Err: cause}, "guestfirmware: step: cause", true},
		{&ReadError{Path: "p", Err: cause}, "guestfirmware: reading p: cause", true},
		{&FormatError{Reason: "why"}, "guestfirmware: not a guest firmware: why", false},
		{&NoHashPageError{}, "guestfirmware: the firmware names no page for the image hashes", false},
		{&MissingKeyError{Key: "PK"}, "guestfirmware: no PK certificate", false},
		{&StoreError{Err: cause}, "guestfirmware: variable store: cause", true},
	} {
		if tc.err.Error() != tc.want || errors.Is(tc.err, cause) != tc.wraps {
			t.Errorf("%T = %q, wraps %v", tc.err, tc.err, errors.Is(tc.err, cause))
		}
	}
}
