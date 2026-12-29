package guestfirmware

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"os"
	"strconv"

	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
)

// The table of GUIDed entries at the end of an OVMF firmware file, as QEMU
// reads it: the footer GUID ends 32 bytes before the end of the file, and the
// entries are read backwards, each one data | uint16 length | GUID.
const (
	tableEndFromFileEnd = 32
	entryLengthSize     = 2
	entryTrailerSize    = entryLengthSize + uefi.GUIDSize
	// hashPageSize is uint32 address | uint32 size.
	hashPageSize = 8
)

// The variable store at the start of the file: a firmware volume header, then
// the store header with the size of the store at offset 16.
const (
	volumeHeaderLengthOffset = 0x30
	storeSizeOffset          = uefi.GUIDSize
	storeHeaderSize          = 28
)

var (
	tableFooterGUID = uefi.MustParseGUID("96b582de-1fb2-45f7-baea-a366c55a082d")
	hashPageGUID    = uefi.MustParseGUID("7255371f-3a3b-4b04-927b-1da6efa8d454")
)

// HashPage is where the firmware expects the table with the SHA-256 of the
// kernel, the initrd and the command line. QEMU writes it there, inside the
// launch measurement, with kernel-hashes=on.
type HashPage struct {
	Address uint32
	Size    uint32
}

// Firmware is a guest firmware file that has a hash page and a variable store.
type Firmware struct {
	data []byte
	page HashPage
	// storeEnd is where the variable store at the start of the file ends.
	storeEnd int
}

// Open reads a firmware file. It refuses one that names no hash page: that
// firmware checks nothing the host passes.
func Open(path string) (*Firmware, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &ReadError{Path: path, Err: err}
	}
	return Parse(data)
}

// Parse is Open on the bytes of a firmware file.
func Parse(data []byte) (*Firmware, error) {
	page, err := findHashPage(data)
	if err != nil {
		return nil, err
	}
	storeEnd, err := findStoreEnd(data)
	if err != nil {
		return nil, err
	}
	fw := &Firmware{data: bytes.Clone(data), page: page, storeEnd: storeEnd}
	if _, err := fw.store(); err != nil {
		return nil, err
	}
	return fw, nil
}

// HashPage is the page the firmware reads the image hashes from.
func (f *Firmware) HashPage() HashPage { return f.page }

// Bytes is a copy of the firmware file.
func (f *Firmware) Bytes() []byte { return bytes.Clone(f.data) }

// Keys are the Secure Boot keys a firmware carries. The firmware starts an
// image only if it is signed by DB or by a certificate DB issued.
type Keys struct {
	PK  *x509.Certificate
	KEK *x509.Certificate
	DB  *x509.Certificate
	// Owner is recorded beside each certificate. UEFI gives it no meaning.
	Owner uefi.GUID
}

// WithKeys returns the firmware with PK, KEK and db in its variable store, and
// nothing else changed. The same keys give the same bytes, because the file is
// part of the launch measurement. A firmware without keys has Secure Boot off
// and checks no signature, so a set with a key left out is refused.
func (f *Firmware) WithKeys(keys Keys) (*Firmware, error) {
	variables := []struct {
		name string
		guid uefi.GUID
		cert *x509.Certificate
	}{
		{"PK", uefi.EFIGlobalVariable, keys.PK},
		{"KEK", uefi.EFIGlobalVariable, keys.KEK},
		{"db", uefi.EFIImageSecurityDatabase, keys.DB},
	}
	store, err := f.store()
	if err != nil {
		return nil, err
	}
	for _, v := range variables {
		if v.cert == nil || len(v.cert.Raw) == 0 {
			return nil, &MissingKeyError{Key: v.name}
		}
		list := uefi.NewSignatureListFromCert(v.cert.Raw, keys.Owner)
		if err := store.SetVariable(v.name, v.guid, uefi.SecureBootAttributes, list.Bytes()); err != nil {
			return nil, &StoreError{Err: err}
		}
	}
	written, err := store.Bytes()
	if err != nil {
		return nil, &StoreError{Err: err}
	}
	out := &Firmware{data: bytes.Clone(f.data), page: f.page, storeEnd: f.storeEnd}
	copy(out.data[:f.storeEnd], written)
	return out, nil
}

// store parses the variable store. It is given the store alone, so nothing it
// writes can reach the code after it.
func (f *Firmware) store() (*uefi.NVRAM, error) {
	store, err := uefi.ParseNVRAM(bytes.Clone(f.data[:f.storeEnd]), "")
	if err != nil {
		return nil, &StoreError{Err: err}
	}
	if !store.IsAuthenticatedStore() {
		return nil, &FormatError{Reason: "the variable store does not hold authenticated variables"}
	}
	return store, nil
}

// findStoreEnd reads the size of the variable store from its headers.
func findStoreEnd(data []byte) (int, error) {
	if len(data) < volumeHeaderLengthOffset+2 {
		return 0, &FormatError{Reason: "the file is " + strconv.Itoa(len(data)) + " bytes"}
	}
	start := int(binary.LittleEndian.Uint16(data[volumeHeaderLengthOffset:]))
	if start < volumeHeaderLengthOffset+2 || start+storeHeaderSize > len(data) {
		return 0, &FormatError{Reason: "no variable store at the start of the file"}
	}
	size := uint64(binary.LittleEndian.Uint32(data[start+storeSizeOffset:]))
	if size < storeHeaderSize || uint64(start)+size > uint64(len(data)) {
		return 0, &FormatError{Reason: "the variable store does not fit in the file"}
	}
	return start + int(size), nil
}

// findHashPage walks the GUIDed table at the end of the file.
func findHashPage(data []byte) (HashPage, error) {
	end := len(data) - tableEndFromFileEnd
	if end < entryTrailerSize || !bytes.Equal(data[end-uefi.GUIDSize:end], tableFooterGUID.Bytes()) {
		return HashPage{}, &FormatError{Reason: "no table of entries at the end of the file"}
	}
	// The length of the footer entry is the length of the whole table.
	end -= entryTrailerSize
	total := int(binary.LittleEndian.Uint16(data[end:]))
	if total < entryTrailerSize || total-entryTrailerSize > end {
		return HashPage{}, &FormatError{Reason: "the table at the end of the file has a wrong length"}
	}
	table := data[end-(total-entryTrailerSize) : end]
	for len(table) > 0 {
		if len(table) < entryTrailerSize {
			return HashPage{}, &FormatError{Reason: "an entry of the table at the end of the file is cut off"}
		}
		trailer := table[len(table)-entryTrailerSize:]
		length := int(binary.LittleEndian.Uint16(trailer))
		if length < entryTrailerSize || length > len(table) {
			return HashPage{}, &FormatError{Reason: "an entry of the table at the end of the file has a wrong length"}
		}
		entry := table[len(table)-length : len(table)-entryTrailerSize]
		if bytes.Equal(trailer[entryLengthSize:], hashPageGUID.Bytes()) {
			if len(entry) != hashPageSize {
				return HashPage{}, &FormatError{Reason: "the hash page entry has a wrong length"}
			}
			page := HashPage{
				Address: binary.LittleEndian.Uint32(entry),
				Size:    binary.LittleEndian.Uint32(entry[4:]),
			}
			if page.Address == 0 || page.Size == 0 {
				return HashPage{}, &NoHashPageError{}
			}
			return page, nil
		}
		table = table[:len(table)-length]
	}
	return HashPage{}, &NoHashPageError{}
}
