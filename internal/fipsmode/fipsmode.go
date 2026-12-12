// Package fipsmode reports whether this process runs in FIPS 140-3 mode, and
// lets the TestMain of a package in this module replace that probe.
//
// The bootstrap packages pick and enforce the deployment transport from the
// FIPS mode: in a FIPS process the default is QUIC and SSH is refused. Tests
// whose fixtures deploy over SSH must run with the non-FIPS rule under
// `make test-fips`, so the probe has to be replaceable. It lives in an
// internal package so that no importer outside this module can switch the
// FIPS transport rule off.
package fipsmode

import "crypto/fips140"

// probe is crypto/fips140.Enabled unless a test replaced it.
var probe = fips140.Enabled

// Enabled reports whether this process runs in FIPS 140-3 mode.
func Enabled() bool { return probe() }

// SetForTesting replaces the FIPS 140-3 mode probe and returns a function that
// restores the previous one. It is for the TestMain of packages whose
// fixtures deploy over SSH, so they run with the non-FIPS transport rule
// under `make test-fips`; production code never calls it. The package is
// internal so that no importer outside this module can switch the FIPS
// transport rule off.
func SetForTesting(enabled func() bool) (restore func()) {
	prev := probe
	probe = enabled
	return func() { probe = prev }
}
