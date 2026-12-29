package measure

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"slices"
)

// SNPShape is what the launch measurement of an SEV-SNP guest covers beside
// its files.
type SNPShape struct {
	// Processors is the number of virtual processors.
	Processors int
	// CPUModel is QEMU's name of the CPU model, such as EPYC-v4.
	CPUModel string
	// Features is the SEV feature word (SEV_FEATURES) every virtual processor
	// starts with. Bit 0 says that SEV-SNP is active. The word is measured as
	// it is given.
	Features uint64
}

const (
	snpPageSize = 4096
	// snpAddressLimit is the end of the 32-bit address space, where the
	// firmware ends.
	snpAddressLimit = 1 << 32
	// snpVMSAAddress is the guest address the state of each virtual processor
	// is measured at.
	snpVMSAAddress = 0xfffffffff000
)

// The page types of SNP_LAUNCH_UPDATE.
const (
	snpPageNormal  = 1
	snpPageVMSA    = 2
	snpPageZero    = 3
	snpPageSecrets = 5
	snpPageCPUID   = 6
)

// The section types of the firmware's SEV metadata.
const (
	snpSectionMemory       = 1
	snpSectionSecrets      = 2
	snpSectionCPUID        = 3
	snpSectionCallingArea  = 4
	snpSectionKernelHashes = 0x10
)

const (
	// snpFooterEnd is the distance of the footer table's end from the end of
	// the firmware file: the reset vector's code follows it.
	snpFooterEnd = 32
	// snpEntryHeader is the length and the GUID after each entry's data.
	snpEntryHeader = 2 + 16

	snpMetadataHeader  = 16
	snpMetadataSection = 12

	// snpHashTableSize is the hash table with the padding QEMU writes.
	snpHashTableSize = 176
)

var (
	snpFooterGUID    = NewGUID(0x96b582de, 0x1fb2, 0x45f7, [8]byte{0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a, 0x08, 0x2d})
	snpHashAreaGUID  = NewGUID(0x7255371f, 0x3a3b, 0x4b04, [8]byte{0x92, 0x7b, 0x1d, 0xa6, 0xef, 0xa8, 0xd4, 0x54})
	snpMetadataGUID  = NewGUID(0xdc886566, 0x984a, 0x4798, [8]byte{0xa7, 0x5e, 0x55, 0x85, 0xa7, 0xbf, 0x67, 0xcc})
	snpResetGUID     = NewGUID(0x00f771de, 0x1a7e, 0x4fcb, [8]byte{0x89, 0x0e, 0x68, 0xc7, 0x7e, 0x2f, 0xb4, 0x4e})
	snpHashTableGUID = NewGUID(0x9438d606, 0x4f22, 0x4cc9, [8]byte{0xb4, 0x79, 0xa7, 0x93, 0xd4, 0x11, 0xfd, 0x21})
	snpCmdlineGUID   = NewGUID(0x97d02dd8, 0xbd20, 0x4c94, [8]byte{0xaa, 0x78, 0xe7, 0x71, 0x4d, 0x36, 0xab, 0x2a})
	snpInitrdGUID    = NewGUID(0x44baf731, 0x3a2f, 0x4bd7, [8]byte{0x9a, 0xf1, 0x41, 0xe2, 0x91, 0x69, 0x78, 0x1d})
	snpKernelGUID    = NewGUID(0x4de79437, 0xabd2, 0x427f, [8]byte{0xb8, 0x35, 0xd5, 0xb1, 0x72, 0xd2, 0x04, 0x5b})
)

// PredictSNPLaunch is the SHA-384 launch digest of an SEV-SNP guest QEMU
// starts with this firmware file, with image as its kernel file, without an
// initrd or a command line, and with kernel-hashes on. The digest covers, in
// this order, the firmware, the sections of its SEV metadata with the page of
// hashes among them, and the first state of each virtual processor (SEV-SNP
// Firmware ABI Specification, section 8.17, SNP_LAUNCH_UPDATE).
func PredictSNPLaunch(firmware, image []byte, shape SNPShape) ([]byte, error) {
	signature, ok := snpProcessorSignatures[shape.CPUModel]
	if !ok {
		return nil, &UnknownCPUModelError{Model: shape.CPUModel}
	}
	if shape.Processors < 1 {
		return nil, &ProcessorCountError{Count: shape.Processors}
	}
	if len(image) == 0 {
		return nil, &MalformedImageError{Reason: "the guest image is empty"}
	}
	fw, err := parseSNPFirmware(firmware)
	if err != nil {
		return nil, err
	}

	var d snpDigest
	base := snpAddressLimit - uint64(len(firmware))
	for at := 0; at < len(firmware); at += snpPageSize {
		d.measure(snpPageNormal, base+uint64(at), firmware[at:at+snpPageSize])
	}
	for _, s := range fw.sections {
		if s.kind == snpSectionKernelHashes {
			d.measure(snpPageNormal, s.base, snpHashPage(image, fw.hashOffset))
			continue
		}
		for at := s.base; at < s.end(); at += snpPageSize {
			d.extend(snpSectionPages[s.kind], at, [sha512.Size384]byte{})
		}
	}
	d.measure(snpPageVMSA, snpVMSAAddress, snpVMSA(snpBootProcessorEntry, signature, shape.Features))
	if shape.Processors > 1 {
		contents := sha512.Sum384(snpVMSA(fw.resetAddress, signature, shape.Features))
		for range shape.Processors - 1 {
			d.extend(snpPageVMSA, snpVMSAAddress, contents)
		}
	}
	return d[:], nil
}

// snpDigest is a launch digest (GCTX.LD). It starts as zeros.
type snpDigest [sha512.Size384]byte

// measure extends the digest with a page whose contents are measured.
func (d *snpDigest) measure(pageType byte, address uint64, page []byte) {
	d.extend(pageType, address, sha512.Sum384(page))
}

// extend replaces the digest with that of the PAGE_INFO structure of one
// page. A page whose contents are not measured has contents of zeros.
func (d *snpDigest) extend(pageType byte, address uint64, contents [sha512.Size384]byte) {
	const size = 0x70
	info := make([]byte, 0, size)
	info = append(info, d[:]...)
	info = append(info, contents[:]...)
	info = binary.LittleEndian.AppendUint16(info, size)
	// The page type, then no IMI page and no permission for VMPL 1 to 3.
	info = append(info, pageType, 0, 0, 0, 0, 0)
	info = binary.LittleEndian.AppendUint64(info, address)
	*d = sha512.Sum384(info)
}

// snpHashPage is the page QEMU writes the hashes into: zeros but for the
// table at offset, with the SHA-256 of the command line, the initrd and the
// kernel file. QEMU hashes the command line with its terminating NUL, so an
// absent one is one zero byte; an absent initrd is no bytes.
func snpHashPage(image []byte, offset int) []byte {
	const entrySize = 16 + 2 + sha256.Size
	table := append([]byte{}, snpHashTableGUID[:]...)
	table = binary.LittleEndian.AppendUint16(table, 16+2+3*entrySize)
	for _, e := range []struct {
		id   GUID
		data []byte
	}{
		{snpCmdlineGUID, []byte{0}},
		{snpInitrdGUID, nil},
		{snpKernelGUID, image},
	} {
		sum := sha256.Sum256(e.data)
		table = append(table, e.id[:]...)
		table = binary.LittleEndian.AppendUint16(table, entrySize)
		table = append(table, sum[:]...)
	}
	page := make([]byte, snpPageSize)
	copy(page[offset:], table)
	return page
}

// snpSectionPages is the page type QEMU gives the pages of each section
// whose contents are not measured.
var snpSectionPages = map[uint32]byte{
	snpSectionMemory:      snpPageZero,
	snpSectionSecrets:     snpPageSecrets,
	snpSectionCPUID:       snpPageCPUID,
	snpSectionCallingArea: snpPageZero,
}

// snpSection is a range of guest memory the firmware asks to have prepared.
type snpSection struct {
	base, length uint64
	kind         uint32
}

func (s snpSection) end() uint64 { return s.base + s.length }

// snpFirmware is what the launch measurement needs from a firmware file.
type snpFirmware struct {
	sections     []snpSection
	hashOffset   int    // of the hash table in its page
	resetAddress uint32 // where the processors after the first start
}

func parseSNPFirmware(file []byte) (*snpFirmware, error) {
	if len(file) == 0 || len(file)%snpPageSize != 0 || uint64(len(file)) >= snpAddressLimit {
		return nil, &MalformedFirmwareError{Reason: fmt.Sprintf("its size of %d bytes is not a whole number of pages below 4 GiB", len(file))}
	}
	table, err := snpFooterTable(file)
	if err != nil {
		return nil, err
	}
	hashArea, ok, err := table.words(snpHashAreaGUID, 2)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &MissingHashPageError{Reason: "its table names no hash page"}
	}
	metadata, ok, err := table.words(snpMetadataGUID, 1)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &MissingHashPageError{Reason: "it has no SEV metadata"}
	}
	reset, ok, err := table.words(snpResetGUID, 1)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &MalformedFirmwareError{Offset: len(file) - snpFooterEnd, Reason: "the table has no reset vector entry"}
	}
	sections, err := snpMetadataSections(file, metadata[0])
	if err != nil {
		return nil, err
	}
	offset, err := snpHashOffset(sections, uint64(hashArea[0]), uint64(hashArea[1]))
	if err != nil {
		return nil, err
	}
	return &snpFirmware{sections: sections, hashOffset: offset, resetAddress: reset[0]}, nil
}

// snpTable holds the entries of the firmware's footer table.
type snpTable map[GUID]snpTableEntry

type snpTableEntry struct {
	offset int // of data in the file
	data   []byte
}

// words reads an entry of n little-endian 32-bit values.
func (t snpTable) words(id GUID, n int) ([]uint32, bool, error) {
	e, ok := t[id]
	if !ok {
		return nil, false, nil
	}
	if len(e.data) != 4*n {
		return nil, false, &MalformedFirmwareError{Offset: e.offset, Reason: fmt.Sprintf("a table entry of %d bytes, not %d", len(e.data), 4*n)}
	}
	out := make([]uint32, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(e.data[4*i:])
	}
	return out, true, nil
}

// snpFooterTable reads the table at the end of the firmware file. It is read
// backwards: each entry is its data, the entry's length and its GUID, and the
// last entry, the footer, holds the length of the whole table.
func snpFooterTable(file []byte) (snpTable, error) {
	end := len(file) - snpFooterEnd
	footer := end - snpEntryHeader
	if !bytes.Equal(file[footer+2:end], snpFooterGUID[:]) {
		return nil, &MalformedFirmwareError{Offset: footer, Reason: "no table at its end"}
	}
	size := int(binary.LittleEndian.Uint16(file[footer:]))
	if size < snpEntryHeader || size > end {
		return nil, &MalformedFirmwareError{Offset: footer, Reason: fmt.Sprintf("a table of %d bytes", size)}
	}
	start := end - size
	table := snpTable{}
	for at := footer; at > start; {
		if at-start < snpEntryHeader {
			return nil, &MalformedFirmwareError{Offset: start, Reason: "a table entry without a length and a GUID"}
		}
		header := at - snpEntryHeader
		length := int(binary.LittleEndian.Uint16(file[header:]))
		if length < snpEntryHeader || length > at-start {
			return nil, &MalformedFirmwareError{Offset: header, Reason: fmt.Sprintf("a table entry of %d bytes", length)}
		}
		id := GUID(file[header+2 : at])
		if _, ok := table[id]; ok {
			return nil, &MalformedFirmwareError{Offset: header, Reason: "two table entries with one GUID"}
		}
		at -= length
		table[id] = snpTableEntry{offset: at, data: file[at:header]}
	}
	return table, nil
}

// snpMetadataSections reads the SEV metadata, which starts fromEnd bytes
// before the end of the file. The sections keep the file's order, which is
// the order they are measured in.
func snpMetadataSections(file []byte, fromEnd uint32) ([]snpSection, error) {
	if uint64(fromEnd) > uint64(len(file)) || fromEnd < snpMetadataHeader {
		return nil, &MalformedFirmwareError{Reason: fmt.Sprintf("SEV metadata %d bytes before the end of the file", fromEnd)}
	}
	start := len(file) - int(fromEnd)
	data := file[start:]
	malformed := func(at int, format string, args ...any) error {
		return &MalformedFirmwareError{Offset: start + at, Reason: fmt.Sprintf(format, args...)}
	}
	if string(data[:4]) != "ASEV" {
		return nil, malformed(0, "SEV metadata without its signature")
	}
	length := uint64(binary.LittleEndian.Uint32(data[4:]))
	version := binary.LittleEndian.Uint32(data[8:])
	count := uint64(binary.LittleEndian.Uint32(data[12:]))
	if version != 1 {
		return nil, malformed(8, "SEV metadata of version %d", version)
	}
	if length > uint64(len(data)) || snpMetadataHeader+count*snpMetadataSection > length {
		return nil, malformed(4, "SEV metadata of %d bytes with %d sections", length, count)
	}

	firmwareBase := snpAddressLimit - uint64(len(file))
	sections := make([]snpSection, count)
	for i := range sections {
		at := snpMetadataHeader + i*snpMetadataSection
		s := snpSection{
			base:   uint64(binary.LittleEndian.Uint32(data[at:])),
			length: uint64(binary.LittleEndian.Uint32(data[at+4:])),
			kind:   binary.LittleEndian.Uint32(data[at+8:]),
		}
		if _, ok := snpSectionPages[s.kind]; !ok && s.kind != snpSectionKernelHashes {
			return nil, malformed(at, "an SEV metadata section of the unknown type %#x", s.kind)
		}
		if s.base%snpPageSize != 0 || s.length%snpPageSize != 0 || s.length == 0 || s.end() > firmwareBase {
			return nil, malformed(at, "an SEV metadata section of %#x bytes at %#x", s.length, s.base)
		}
		sections[i] = s
	}

	sorted := slices.Clone(sections)
	slices.SortFunc(sorted, func(a, b snpSection) int { return cmp.Compare(a.base, b.base) })
	for i := 1; i < len(sorted); i++ {
		if sorted[i].base < sorted[i-1].end() {
			return nil, malformed(snpMetadataHeader, "two SEV metadata sections share the page at %#x", sorted[i].base)
		}
	}
	return sections, nil
}

// snpHashOffset is the offset of the hash table in its page. The page is the
// one section of its type, and the area the firmware's table names for the
// hashes lies in it.
func snpHashOffset(sections []snpSection, base, size uint64) (int, error) {
	var page *snpSection
	for i := range sections {
		if sections[i].kind != snpSectionKernelHashes {
			continue
		}
		if page != nil {
			return 0, &MalformedFirmwareError{Reason: "two SEV metadata sections for the hashes"}
		}
		page = &sections[i]
	}
	if page == nil {
		return 0, &MissingHashPageError{Reason: "its SEV metadata has no section for the hashes"}
	}
	if page.length != snpPageSize {
		return 0, &MalformedFirmwareError{Reason: fmt.Sprintf("a section of %#x bytes for the hashes, not one page", page.length)}
	}
	if size < snpHashTableSize || base < page.base || base+size > page.end() {
		return 0, &MalformedFirmwareError{Reason: fmt.Sprintf("an area of %#x bytes at %#x for the hashes, with their page at %#x", size, base, page.base)}
	}
	return int(base - page.base), nil
}
