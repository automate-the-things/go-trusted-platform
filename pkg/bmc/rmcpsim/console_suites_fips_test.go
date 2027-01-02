// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build fips

package rmcpsim

// The answers of the FIPS build to an Open Session Request with SHA-1: its
// packet code knows SHA-256 only.
const (
	sha1AuthStatus      = rmcpStatusInvalidAuth
	sha1IntegrityStatus = rmcpStatusInvalidIntegrity
)
