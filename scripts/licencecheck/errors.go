package main

import (
	"errors"
	"fmt"
	"strings"
)

// ErrUsage is returned when no source is given.
var ErrUsage = errors.New("licencecheck: usage: licencecheck -allowlist <file> [-go <go command>] [-tags <build tags>] [-first-party <module path prefix>] [-shipped <module dir>]... [-build <module dir>]... [-npm <package-lock.json>]...")

// AllowlistError reports an allowlist file that cannot be used: unreadable,
// not JSON, an unknown field, or an exception with an empty field.
type AllowlistError struct {
	File   string
	Reason string
}

func (e *AllowlistError) Error() string {
	return fmt.Sprintf("licencecheck: allowlist %s: %s", e.File, e.Reason)
}

// GoCommandError reports a go command that failed to run.
type GoCommandError struct {
	Dir    string
	Args   []string
	Stderr string
	Err    error
}

func (e *GoCommandError) Error() string {
	return fmt.Sprintf("licencecheck: go %s in %s: %v: %s", strings.Join(e.Args, " "), e.Dir, e.Err, strings.TrimSpace(e.Stderr))
}

func (e *GoCommandError) Unwrap() error { return e.Err }

// ListOutputError reports `go list -json` output that does not decode.
type ListOutputError struct {
	Dir string
	Err error
}

func (e *ListOutputError) Error() string {
	return fmt.Sprintf("licencecheck: decoding go list output in %s: %v", e.Dir, e.Err)
}

func (e *ListOutputError) Unwrap() error { return e.Err }

// ModuleNotDownloadedError reports a module of the build list whose source is
// not in the module cache and could not be downloaded, so its licence file
// cannot be read. It is never a pass.
type ModuleNotDownloadedError struct {
	ModuleDir string
	Module    string
	Version   string
	// Reason is the go command's error text, empty when it gave none.
	Reason string
}

func (e *ModuleNotDownloadedError) Error() string {
	reason := strings.Join(strings.Fields(e.Reason), " ")
	if reason == "" {
		reason = "the go command names none"
	}
	return fmt.Sprintf("licencecheck: %s %s is in the build list of %s but has no source directory: %s", e.Module, e.Version, e.ModuleDir, reason)
}

// DownloadDirError reports that the empty directory modules are downloaded
// from could not be made.
type DownloadDirError struct {
	Err error
}

func (e *DownloadDirError) Error() string {
	return fmt.Sprintf("licencecheck: making a directory to download modules from: %v", e.Err)
}

func (e *DownloadDirError) Unwrap() error { return e.Err }

// PackageNotLoadedError reports a package the build needs that the go
// command could not load, so the module it belongs to, and with it the
// licence, is not known. It is never a pass.
type PackageNotLoadedError struct {
	ModuleDir  string
	ImportPath string
	// Reason is the go command's error text, empty when it gave none.
	Reason string
}

func (e *PackageNotLoadedError) Error() string {
	// The go command wraps some messages over lines; a report line is one.
	reason := strings.Join(strings.Fields(e.Reason), " ")
	if reason == "" {
		reason = "the go command names no module for it"
	}
	return fmt.Sprintf("licencecheck: package %s is needed by the build of %s but could not be loaded: %s", e.ImportPath, e.ModuleDir, reason)
}

// LicenceFileError reports a licence file or module directory that cannot
// be read.
type LicenceFileError struct {
	Path string
	Err  error
}

func (e *LicenceFileError) Error() string {
	return fmt.Sprintf("licencecheck: reading %s: %v", e.Path, e.Err)
}

func (e *LicenceFileError) Unwrap() error { return e.Err }

// LockfileError reports a package-lock.json that cannot be read or decoded.
type LockfileError struct {
	File string
	Err  error
}

func (e *LockfileError) Error() string {
	return fmt.Sprintf("licencecheck: reading %s: %v", e.File, e.Err)
}

func (e *LockfileError) Unwrap() error { return e.Err }
