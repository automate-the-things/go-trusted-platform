package disklessroot

import (
	"slices"
	"strconv"
	"strings"
)

// BootModelConfidential is the boot model of a confidential guest: the root is
// the diskless image, read from two read-only disks instead of over HTTP.
const BootModelConfidential = "confidential"

// ParamVerityHash names the dm-verity hash of a confidential guest's root.
const ParamVerityHash = "platform_verity_hash"

// The serial numbers of the disks that hold RootFSFile and VerityFile. They
// only locate the disks: dm-verity under the root hash decides whether the
// bytes are the right ones.
const (
	RootDiskSerial   = "tp-root"
	VerityDiskSerial = "tp-verity"
)

// paramNBDServer is the root address of a diskless-nbd node, nbd.ParamServer,
// which only a binary with the nbd build tag defines.
const paramNBDServer = "platform_nbd_server"

// confidentialRefusedParams are the parameters that say a root or an image
// comes over the network. A confidential guest's line carries none of them.
var confidentialRefusedParams = []string{ParamRootFSURL, ParamVerityURL, paramNBDServer, ParamBootImage}

// ConfidentialParams are the root parameters of a confidential guest: those of
// BootParams without the addresses, and with the hash named.
type ConfidentialParams struct {
	Hash       string
	RootHash   string
	Salt       string
	RootFSSize int64
	VeritySize int64
}

// NewConfidentialParams turns a diskless root's manifest into the parameters
// of a guest that reads the same root from its disks.
func NewConfidentialParams(m Manifest) (ConfidentialParams, error) {
	if err := m.Validate(); err != nil {
		return ConfidentialParams{}, err
	}
	return ConfidentialParams{
		Hash:       HashAlgorithm,
		RootHash:   m.RootHash,
		Salt:       m.Salt,
		RootFSSize: m.RootFSSize,
		VeritySize: m.VeritySize,
	}, nil
}

// Validate checks every parameter.
func (p ConfidentialParams) Validate() error {
	if p.Hash != HashAlgorithm {
		return &FieldError{Field: ParamVerityHash, Reason: "must be " + HashAlgorithm + ", got " + strconv.Quote(p.Hash)}
	}
	if err := ValidateRootHash(p.RootHash); err != nil {
		return err
	}
	if err := ValidateSalt(p.Salt); err != nil {
		return err
	}
	return validateSizes(p.RootFSSize, p.VeritySize)
}

// DataBlocks is the number of dm-verity data blocks the root image covers.
func (p ConfidentialParams) DataBlocks() int64 {
	return p.RootFSSize / BlockSize
}

// Args renders the parameters, boot model first, for a kernel command line.
func (p ConfidentialParams) Args() []string {
	return []string{
		ParamBootModel + "=" + BootModelConfidential,
		ParamVerityHash + "=" + p.Hash,
		ParamRootHash + "=" + p.RootHash,
		ParamVeritySalt + "=" + p.Salt,
		ParamRootFSSize + "=" + strconv.FormatInt(p.RootFSSize, 10),
		ParamVeritySize + "=" + strconv.FormatInt(p.VeritySize, 10),
	}
}

// ConfidentialParamsFromCmdline reads a confidential guest's root parameters
// from a kernel command line. ok is true when the line names the confidential
// boot model anywhere, also beside another model; the line must then carry
// that model alone, no address, and every other parameter, valid. Without
// ParamVerityHash the hash is SHA-256.
func ConfidentialParamsFromCmdline(cmdline string) (ConfidentialParams, bool, error) {
	if !slices.Contains(strings.Fields(cmdline), ParamBootModel+"="+BootModelConfidential) {
		return ConfidentialParams{}, false, nil
	}
	values, err := scanCmdline(cmdline, BootModelConfidential, ParamVerityHash, paramNBDServer)
	if err != nil {
		return ConfidentialParams{}, true, err
	}
	for _, param := range confidentialRefusedParams {
		if _, ok := values[param]; ok {
			return ConfidentialParams{}, true, &FieldError{Field: param, Reason: "is not allowed with " + ParamBootModel + "=" + BootModelConfidential}
		}
	}
	rootfsSize, veritySize, err := parseSizes(values)
	if err != nil {
		return ConfidentialParams{}, true, err
	}
	params := ConfidentialParams{
		Hash:       HashAlgorithm,
		RootHash:   values[ParamRootHash],
		Salt:       values[ParamVeritySalt],
		RootFSSize: rootfsSize,
		VeritySize: veritySize,
	}
	if hash, ok := values[ParamVerityHash]; ok {
		params.Hash = hash
	}
	if err := params.Validate(); err != nil {
		return ConfidentialParams{}, true, err
	}
	return params, true, nil
}
