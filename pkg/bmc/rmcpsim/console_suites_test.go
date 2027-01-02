// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !fips

package rmcpsim

// The answers of this build to an Open Session Request with SHA-1: it speaks
// SHA-1 to older controllers.
const (
	sha1AuthStatus      = rmcpStatusOK
	sha1IntegrityStatus = rmcpStatusOK
)
