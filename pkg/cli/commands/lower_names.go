// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package commands

// lowerResolution is how a command name that platformctl shares with a client
// of a lower layer gets one meaning.
type lowerResolution string

const (
	// lowerMeaningStays: the two mean different things. The name keeps the
	// lower meaning and the command here gets the name in NewName.
	lowerMeaningStays lowerResolution = "the lower meaning stays"
	// lowerOneGroup: one command group holds the verbs of both.
	lowerOneGroup lowerResolution = "one group"
	// lowerOneCommand: one command serves both.
	lowerOneCommand lowerResolution = "one command"
	// lowerAfterComparison: the command here is a copy. It gives way when the
	// lower command has everything the copy has.
	lowerAfterComparison lowerResolution = "after the comparison"
	// lowerSecondName: the command here is a copy under another name, which
	// stays as a second name of the lower command.
	lowerSecondName lowerResolution = "a second name"
)

// lowerName is one command name that platformctl shares with quicbaas,
// xkmsctl or qrdb.
type lowerName struct {
	// Name is the command path in platformctl, without the program.
	Name string
	// LowerName is the command path in the lower client where it is not Name.
	LowerName string
	// Below is what the name means in the lower client.
	Below string
	// Here is what the name means in platformctl.
	Here string
	// Resolution is how the name gets one meaning.
	Resolution lowerResolution
	// NewName is the name the command here gets when the lower meaning stays.
	NewName string
}

// lowerNames is the table of docs/plans/4544.md, "Names that both clients
// use", as far as a released lower client has the name. A row stands for the
// commands below its name as well, unless one of them has a row of its own.
var lowerNames = []lowerName{
	{
		Name: "registry", Resolution: lowerMeaningStays, NewName: "image",
		Below: "go-quicbaas's service registry",
		Here:  "the image registry: push, pull, list, inspect, delete, status",
	},
	{
		Name: "acme", Resolution: lowerOneGroup,
		Below: "the server's side: challenges and orders",
		Here:  "the client's side: an account and its certificates",
	},
	{
		Name: "acme renew", Resolution: lowerMeaningStays, NewName: "acme client renew",
		Below: "the server's side: challenges and orders",
		Here:  "the client's side: a certificate requested, renewed and downloaded",
	},
	{
		Name: "tpm policy", Resolution: lowerMeaningStays, NewName: "tpm platform-policy",
		Below: "go-xkms's named policies",
		Here:  "the platform's register policy",
	},
	{
		Name: "piv import", Resolution: lowerMeaningStays, NewName: "piv import-key",
		Below: "a certificate into a slot",
		Here:  "a private key into a slot",
	},
	{
		Name: "bootstrap", Resolution: lowerOneGroup,
		Below: "how a client comes to trust a server",
		Here:  "the same five ways, and the start of a platform: run, deploy, teardown, status and others",
	},
	{Name: "init", Resolution: lowerOneGroup, Below: "the first start of a node", Here: "the same"},
	{Name: "barrier", Resolution: lowerOneGroup, Below: "the seal of the storage", Here: "the same"},
	{Name: "ceremony", Resolution: lowerOneGroup, Below: "the ceremony of the key holders", Here: "the same"},
	{Name: "auth", Resolution: lowerOneGroup, Below: "sign-in and its factors", Here: "the same"},
	{Name: "admin", Resolution: lowerOneGroup, Below: "the administrators of a server", Here: "the same"},
	{Name: "tenant", Resolution: lowerOneGroup, Below: "the tenants of a server", Here: "the same"},
	{Name: "attestation", Resolution: lowerOneGroup, Below: "the proof of a node's state", Here: "the same"},
	{Name: "fido2", Resolution: lowerOneGroup, Below: "FIDO2 security keys", Here: "the same"},
	{Name: "iam", Resolution: lowerOneGroup, Below: "users, groups, roles and policies", Here: "the same"},
	{Name: "version", Resolution: lowerOneGroup, Below: "the version of the program", Here: "the same"},
	{Name: "ca", Resolution: lowerOneGroup, Below: "the certificate authority of a server", Here: "the same"},
	{Name: "piv", Resolution: lowerOneGroup, Below: "the slots of a PIV card", Here: "the same"},
	{
		Name: "ca issue", Resolution: lowerOneCommand,
		Below: "a certificate from the tenant's CA",
		Here:  "the same, with the key made in a key store of the server that the caller names",
	},
	{Name: "ca revoke", Resolution: lowerOneCommand, Below: "a certificate revoked", Here: "the same"},
	{Name: "ca bundle", Resolution: lowerOneCommand, Below: "the certificates of the CA", Here: "the same"},
	{Name: "status", Resolution: lowerOneCommand, Below: "the state of the server", Here: "the state of the platform"},
	{Name: "health", LowerName: "admin health", Resolution: lowerOneCommand, Below: "the state of the node", Here: "the state of the platform"},
	{Name: "kms", Resolution: lowerAfterComparison, Below: "the keys of the key service", Here: "a copy"},
	{Name: "kms crypto", LowerName: "crypto", Resolution: lowerAfterComparison, Below: "encryption, hashes and random bytes", Here: "a copy"},
	{Name: "kms dek", LowerName: "dek", Resolution: lowerAfterComparison, Below: "data encryption keys", Here: "a copy"},
	{Name: "cache", Resolution: lowerAfterComparison, Below: "the cache of a node", Here: "the cache of the platform"},
	{Name: "credential", Resolution: lowerAfterComparison, Below: "stored credentials by name", Here: "the same"},
	{Name: "scheduler", Resolution: lowerOneGroup, Below: "scheduled jobs, in the group job, and the placement of work", Here: "scheduled jobs"},
	{Name: "scheduler cancel", LowerName: "scheduler job cancel", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "scheduler create", LowerName: "scheduler job create", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "scheduler delete", LowerName: "scheduler job delete", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "scheduler get", LowerName: "scheduler job get", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "scheduler history", LowerName: "scheduler job history", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "scheduler list", LowerName: "scheduler job list", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "scheduler pause", LowerName: "scheduler job pause", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "scheduler resume", LowerName: "scheduler job resume", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "scheduler trigger", LowerName: "scheduler job trigger", Resolution: lowerSecondName, Below: "a verb of the group job", Here: "the same"},
	{Name: "kms secrets", LowerName: "secrets", Resolution: lowerSecondName, Below: "the stored secrets", Here: "a copy"},
	{Name: "objectstorage", LowerName: "object", Resolution: lowerSecondName, Below: "buckets and objects", Here: "a copy"},
	{Name: "messaging", LowerName: "msg", Resolution: lowerSecondName, Below: "channels, messages and subscriptions", Here: "a copy"},
}
