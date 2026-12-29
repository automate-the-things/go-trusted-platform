// SPDX-License-Identifier: Apache-2.0

// Package wireversion holds the number of the gRPC API's wire contract.
package wireversion

// WireVersion is the number of the gRPC API contract in pkg/api/grpc/proto.
//
// It rises by exactly one with each breaking change of those .proto files, in
// the same change, and never falls. scripts/check-proto-breaking.sh reads it
// here and refuses a breaking change that leaves it alone, so it stays a plain
// decimal integer on one line. docs/public-surface/surfaces.yaml lists it
// (grpc-wire-version) and changes with it.
//
// It is not the release version: a release that breaks nothing keeps it, and
// GetVersion answers both.
const WireVersion = 1
