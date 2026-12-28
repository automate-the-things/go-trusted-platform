// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

// Command releasesbom binds the CycloneDX JSON SBOM syft writes to the release
// artifact it describes, and checks it (SPEC row sbom, #3458). It is run by
// scripts/release-assets.sh.
//
//	releasesbom finish -in <raw> -out <sbom> -name <name> -version <version>
//	                   -time <unix seconds> (-file <asset> | -digest sha256:<hex>)
//	releasesbom check  -version <version> -dir <dir> <asset>...
//
// finish names the artifact, its version and its SHA-256 in the SBOM's
// metadata, and makes the SBOM a function of the artifact and the commit: the
// random serial number goes and the timestamp is the commit's. Go records no
// version for this project's own modules in a binary, so for a file they get
// the release's version and the project's licence. It writes nothing that check
// would refuse.
//
// check reads <dir>/<asset>.cdx.json for each asset and refuses one that is
// not a CycloneDX SBOM of that very file, or that leaves a dependency without
// a version or a licence. The licences of an image's packages are not judged.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	coreModule = "github.com/jeremyhahn/go-trusted-platform"
	sdkModule  = coreModule + "/sdk/go"
	// projectLicence is the project's own licence as an SPDX expression.
	projectLicence = "AGPL-3.0-only OR LicenseRef-Commercial"
	unknownVersion = "UNKNOWN"
	sbomSuffix     = ".cdx.json"
)

var (
	errUsage  = errors.New("usage: releasesbom finish|check (see the package comment)")
	errDigest = errors.New("the digest is not sha256:<64 hex digits>")

	digestPattern = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)
)

// SBOMError reports an SBOM that does not describe its artifact.
type SBOMError struct {
	Name   string
	Reason string
}

func (e *SBOMError) Error() string {
	return fmt.Sprintf("the SBOM of %s %s", e.Name, e.Reason)
}

// artifact is what an SBOM must describe. A file's dependencies must each
// have a version and a licence; an image's packages are listed as found.
type artifact struct {
	name, version, sha256 string
	file                  bool
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "releasesbom:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "finish":
		return runFinish(args[1:])
	case "check":
		return runCheck(args[1:])
	default:
		return errUsage
	}
}

func runFinish(args []string) error {
	fs := flag.NewFlagSet("finish", flag.ContinueOnError)
	in := fs.String("in", "", "the SBOM syft wrote")
	out := fs.String("out", "", "the SBOM to write")
	name := fs.String("name", "", "the artifact's name")
	version := fs.String("version", "", "the release's version")
	seconds := fs.Int64("time", 0, "the commit's time in unix seconds")
	file := fs.String("file", "", "the artifact, a file")
	digest := fs.String("digest", "", "the artifact's digest, an image")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("finish: %w", err)
	}
	if fs.NArg() != 0 || *in == "" || *out == "" || *name == "" || *version == "" || *seconds <= 0 || (*file == "") == (*digest == "") {
		return errUsage
	}
	a := artifact{name: *name, version: *version, file: *file != ""}
	if a.file {
		sum, err := fileSHA256(*file)
		if err != nil {
			return err
		}
		a.sha256 = sum
	} else {
		m := digestPattern.FindStringSubmatch(*digest)
		if m == nil {
			return fmt.Errorf("%w: %q", errDigest, *digest)
		}
		a.sha256 = m[1]
	}
	doc, err := readSBOM(*in, a.name)
	if err != nil {
		return err
	}
	finish(doc, a, time.Unix(*seconds, 0))
	if err := check(doc, a); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("encode the SBOM of %s: %w", a.name, err)
	}
	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil { // #nosec G306 -- a published release asset
		return fmt.Errorf("write the SBOM of %s: %w", a.name, err)
	}
	return nil
}

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	version := fs.String("version", "", "the release's version")
	dir := fs.String("dir", "", "the directory of the assets")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("check: %w", err)
	}
	if *version == "" || *dir == "" || fs.NArg() == 0 {
		return errUsage
	}
	for _, name := range fs.Args() {
		sum, err := fileSHA256(filepath.Join(*dir, name))
		if err != nil {
			return err
		}
		doc, err := readSBOM(filepath.Join(*dir, name+sbomSuffix), name)
		if err != nil {
			return err
		}
		if err := check(doc, artifact{name: name, version: *version, sha256: sum, file: true}); err != nil {
			return err
		}
	}
	return nil
}

// finish binds doc to a, with nothing random or of the build's moment in it.
func finish(doc map[string]any, a artifact, commit time.Time) {
	delete(doc, "serialNumber")
	meta := object(doc["metadata"])
	meta["timestamp"] = commit.UTC().Format(time.RFC3339)
	comp := object(meta["component"])
	comp["name"] = a.name
	comp["version"] = a.version
	comp["hashes"] = []any{map[string]any{"alg": "SHA-256", "content": a.sha256}}
	meta["component"] = comp
	doc["metadata"] = meta
	if !a.file {
		return
	}
	for _, c := range list(doc["components"]) {
		m := object(c)
		if name := text(m["name"]); name != coreModule && name != sdkModule {
			continue
		}
		if v := text(m["version"]); v == "" || v == unknownVersion {
			m["version"] = "v" + a.version
		}
		if len(list(m["licenses"])) == 0 {
			m["licenses"] = []any{map[string]any{"expression": projectLicence}}
		}
	}
}

// check refuses a doc that is not the CycloneDX SBOM of a.
func check(doc map[string]any, a artifact) error {
	refuse := func(format string, args ...any) error {
		return &SBOMError{Name: a.name, Reason: fmt.Sprintf(format, args...)}
	}
	if text(doc["bomFormat"]) != "CycloneDX" || text(doc["specVersion"]) == "" {
		return refuse("is not CycloneDX JSON")
	}
	comp := object(object(doc["metadata"])["component"])
	if got := text(comp["name"]); got != a.name {
		return refuse("names %q", got)
	}
	if got := text(comp["version"]); got != a.version {
		return refuse("is of version %q, not %s", got, a.version)
	}
	hashes := list(comp["hashes"])
	if len(hashes) != 1 || text(object(hashes[0])["alg"]) != "SHA-256" || text(object(hashes[0])["content"]) != a.sha256 {
		return refuse("does not hold the artifact's SHA-256 %s", a.sha256)
	}
	libraries := 0
	for _, c := range list(doc["components"]) {
		m := object(c)
		if text(m["type"]) != "library" {
			continue
		}
		libraries++
		if !a.file {
			continue
		}
		name := text(m["name"])
		if name == "" {
			return refuse("lists a dependency without a name")
		}
		if v := text(m["version"]); v == "" || v == unknownVersion {
			return refuse("lists %s without a version", name)
		}
		if !licensed(m) {
			return refuse("lists %s without a licence", name)
		}
	}
	if libraries == 0 {
		return refuse("lists no package")
	}
	return nil
}

// licensed is whether component m states a licence: an SPDX id, a name or an
// expression.
func licensed(m map[string]any) bool {
	for _, l := range list(m["licenses"]) {
		entry := object(l)
		licence := object(entry["license"])
		if text(entry["expression"]) != "" || text(licence["id"]) != "" || text(licence["name"]) != "" {
			return true
		}
	}
	return false
}

func readSBOM(path, name string) (map[string]any, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the caller names the release's files
	if err != nil {
		return nil, fmt.Errorf("read the SBOM of %s: %w", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode the SBOM of %s: %w", name, err)
	}
	if doc == nil {
		return nil, &SBOMError{Name: name, Reason: "is not CycloneDX JSON"}
	}
	return doc, nil
}

func fileSHA256(path string) (sum string, err error) {
	f, err := os.Open(path) // #nosec G304 -- the caller names the release's files
	if err != nil {
		return "", fmt.Errorf("open the artifact: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// object, list and text read a decoded JSON value, empty when it is of
// another type; object never returns nil.
func object(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func text(v any) string {
	s, _ := v.(string)
	return s
}
