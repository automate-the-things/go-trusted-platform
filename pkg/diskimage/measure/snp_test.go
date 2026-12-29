package measure

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The GUIDs of the firmware's footer table, in the byte order of the file.
const (
	testFooterGUID    = "de82b596b21ff745baeaa366c55a082d"
	testHashTableGUID = "1f3755723b3a044b927b1da6efa8d454"
	testMetadataGUID  = "666588dc4a989847a75e5585a7bf67cc"
	testResetGUID     = "de71f7007e1acb4f890e68c77e2fb44e"
)

const testFirmwareSize = 0x4000

// testFirmware describes a made-up firmware file. testdata/snp/firmware.fd
// is the one defaultTestFirmware builds.
type testFirmware struct {
	metadata   bool
	sections   [][3]uint32 // base, length, type
	hashTable  []uint32    // base, size; nil leaves the entry out
	resetEntry bool
	noFooter   bool
}

func defaultTestFirmware() testFirmware {
	return testFirmware{
		metadata: true,
		sections: [][3]uint32{
			{0x800000, 0x9000, 1},
			{0x80a000, 0x3000, 1},
			{0x80d000, 0x1000, 2},
			{0x80e000, 0x1000, 3},
			{0x80f000, 0x1000, 4},
			{0x810000, 0x1000, 0x10},
			{0x811000, 0xf000, 1},
		},
		hashTable:  []uint32{0x810c00, 0x400},
		resetEntry: true,
	}
}

func (f testFirmware) build(t *testing.T) []byte {
	t.Helper()
	le := binary.LittleEndian
	file := make([]byte, testFirmwareSize)
	for i := range file {
		file[i] = byte(i*7) ^ byte(i>>8)
	}

	const metadataAt = 0x1000
	metadata := []byte("ASEV")
	metadata = le.AppendUint32(metadata, uint32(16+12*len(f.sections)))
	metadata = le.AppendUint32(metadata, 1)
	metadata = le.AppendUint32(metadata, uint32(len(f.sections)))
	for _, section := range f.sections {
		for _, v := range section {
			metadata = le.AppendUint32(metadata, v)
		}
	}
	copy(file[metadataAt:], metadata)

	var table []byte
	entry := func(id string, values ...uint32) {
		for _, v := range values {
			table = le.AppendUint32(table, v)
		}
		table = le.AppendUint16(table, uint16(4*len(values)+18))
		table = append(table, unhex(t, id)...)
	}
	if f.hashTable != nil {
		entry(testHashTableGUID, f.hashTable...)
	}
	if f.metadata {
		entry(testMetadataGUID, testFirmwareSize-metadataAt)
	}
	if f.resetEntry {
		entry(testResetGUID, 0x0080b004)
	}
	table = le.AppendUint16(table, uint16(len(table)+18))
	table = append(table, unhex(t, testFooterGUID)...)
	if !f.noFooter {
		copy(file[testFirmwareSize-32-len(table):], table)
	}
	return file
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func readSNPTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "snp", name))
	require.NoError(t, err)
	return data
}

var testSNPShape = SNPShape{Processors: 2, CPUModel: "EPYC-v4", Features: 1}

// TestPredictSNPLaunch_KnownVectors compares with the digests an independent
// calculator gave for the same files (testdata/snp/README.md).
func TestPredictSNPLaunch_KnownVectors(t *testing.T) {
	firmware := readSNPTestdata(t, "firmware.fd")
	image := readSNPTestdata(t, "image.efi")
	require.True(t, bytes.Equal(defaultTestFirmware().build(t), firmware),
		"testdata/snp/firmware.fd is not the firmware these tests build")

	var vectors []struct {
		Processors int    `json:"processors"`
		CPUModel   string `json:"cpu_model"`
		Features   uint64 `json:"features"`
		Digest     string `json:"digest"`
	}
	require.NoError(t, json.Unmarshal(readSNPTestdata(t, "vectors.json"), &vectors))
	require.NotEmpty(t, vectors)
	models := map[string]bool{}
	for _, v := range vectors {
		models[v.CPUModel] = true
		got, err := PredictSNPLaunch(firmware, image, SNPShape{Processors: v.Processors, CPUModel: v.CPUModel, Features: v.Features})
		require.NoError(t, err)
		assert.Equal(t, v.Digest, hex.EncodeToString(got), "%d x %s, features %#x", v.Processors, v.CPUModel, v.Features)
	}
	for model := range snpProcessorSignatures {
		assert.True(t, models[model], "no vector for CPU model %s", model)
	}
}

func TestPredictSNPLaunch_EachInputChangesTheDigest(t *testing.T) {
	firmware := defaultTestFirmware().build(t)
	image := []byte("image")
	otherFirmware := bytes.Clone(firmware)
	otherFirmware[0] ^= 1

	tests := map[string]struct {
		firmware, image []byte
		shape           SNPShape
	}{
		"base":         {firmware, image, testSNPShape},
		"firmware":     {otherFirmware, image, testSNPShape},
		"image":        {firmware, []byte("imagf"), testSNPShape},
		"processors":   {firmware, image, SNPShape{Processors: 3, CPUModel: "EPYC-v4", Features: 1}},
		"CPU model":    {firmware, image, SNPShape{Processors: 2, CPUModel: "EPYC-Milan", Features: 1}},
		"feature word": {firmware, image, SNPShape{Processors: 2, CPUModel: "EPYC-v4", Features: 0x21}},
	}
	seen := map[string]string{}
	for name, tt := range tests {
		digest, err := PredictSNPLaunch(tt.firmware, tt.image, tt.shape)
		require.NoError(t, err, name)
		require.Len(t, digest, 48, name)
		again, err := PredictSNPLaunch(tt.firmware, tt.image, tt.shape)
		require.NoError(t, err, name)
		assert.Equal(t, digest, again, name)
		if other, ok := seen[string(digest)]; ok {
			t.Errorf("%s and %s have the same digest", name, other)
		}
		seen[string(digest)] = name
	}
}

// TestPredictSNPLaunch_EmptyInitrdAndCommandLineAreHashed pins the hash page:
// QEMU hashes an absent initrd as no bytes and an absent command line as its
// terminating NUL.
func TestPredictSNPLaunch_EmptyInitrdAndCommandLineAreHashed(t *testing.T) {
	image := []byte("image")
	kernel := sha256.Sum256(image)

	table := unhex(t, "06d63894224fc94cb479a793d411fd21"+"a800"+
		"d82dd09720bd944caa78e7714d36ab2a"+"3200"+
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"+
		"31f7ba442f3ad74b9af141e29169781d"+"3200"+
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"+
		"3794e74dd2ab7f42b835d5b172d2045b"+"3200")
	table = append(table, kernel[:]...)
	want := make([]byte, 4096)
	copy(want[0xc00:], table)

	assert.Equal(t, want, snpHashPage(image, 0xc00))
}

func TestPredictSNPLaunch_FirmwareWithoutAHashPageRefused(t *testing.T) {
	noEntry := defaultTestFirmware()
	noEntry.hashTable = nil
	noSection := defaultTestFirmware()
	noSection.sections = noSection.sections[:5]
	noMetadata := defaultTestFirmware()
	noMetadata.metadata = false

	for name, f := range map[string]testFirmware{
		"no table entry": noEntry, "no metadata section": noSection, "no metadata": noMetadata,
	} {
		t.Run(name, func(t *testing.T) {
			digest, err := PredictSNPLaunch(f.build(t), []byte("image"), testSNPShape)
			var missing *MissingHashPageError
			require.ErrorAs(t, err, &missing)
			assert.NotEmpty(t, missing.Error())
			assert.Nil(t, digest)
		})
	}
}

func TestPredictSNPLaunch_UnknownCPUModelRefused(t *testing.T) {
	for _, model := range []string{"", "host", "max", "epyc-v4", "EPYC-v4 "} {
		shape := testSNPShape
		shape.CPUModel = model
		digest, err := PredictSNPLaunch(defaultTestFirmware().build(t), []byte("image"), shape)
		var unknown *UnknownCPUModelError
		require.ErrorAs(t, err, &unknown, "%q", model)
		assert.Equal(t, model, unknown.Model)
		assert.NotEmpty(t, unknown.Error())
		assert.Nil(t, digest)
	}
}

func TestPredictSNPLaunch_NoProcessorRefused(t *testing.T) {
	for _, n := range []int{0, -1} {
		shape := testSNPShape
		shape.Processors = n
		_, err := PredictSNPLaunch(defaultTestFirmware().build(t), []byte("image"), shape)
		var count *ProcessorCountError
		require.ErrorAs(t, err, &count)
		assert.Equal(t, n, count.Count)
		assert.NotEmpty(t, count.Error())
	}
}

func TestPredictSNPLaunch_EmptyImageRefused(t *testing.T) {
	_, err := PredictSNPLaunch(defaultTestFirmware().build(t), nil, testSNPShape)
	var malformed *MalformedImageError
	require.ErrorAs(t, err, &malformed)
}

func TestPredictSNPLaunch_MalformedFirmwareRefused(t *testing.T) {
	le := binary.LittleEndian
	const (
		footer   = testFirmwareSize - 32 - 18
		reset    = footer - 22 // the entries, each at its first data byte
		metaRef  = reset - 22
		hashRef  = metaRef - 26
		metadata = 0x1000
	)
	section := func(i int, field int) int { return metadata + 16 + 12*i + 4*field }
	put32 := func(at int, v uint32) func([]byte) []byte {
		return func(b []byte) []byte { le.PutUint32(b[at:], v); return b }
	}
	put16 := func(at int, v uint16) func([]byte) []byte {
		return func(b []byte) []byte { le.PutUint16(b[at:], v); return b }
	}

	tests := map[string]func([]byte) []byte{
		"empty":                          func([]byte) []byte { return nil },
		"not whole pages":                func(b []byte) []byte { return b[1:] },
		"no footer":                      func(b []byte) []byte { b[footer+2] ^= 1; return b },
		"table shorter than its footer":  put16(footer, 17),
		"table longer than the file":     put16(footer, 0xffff),
		"entry shorter than its header":  put16(reset+4, 17),
		"entry longer than the table":    put16(reset+4, 0x200),
		"entry leaves a remainder":       put16(footer, 22+22+26+18+5),
		"no reset entry":                 func(b []byte) []byte { b[reset+6] ^= 1; return b },
		"same entry twice":               func(b []byte) []byte { copy(b[metaRef+4:], b[reset+4:reset+22]); return b },
		"short hash table entry":         func(b []byte) []byte { copy(b[metaRef+6:], b[hashRef+10:hashRef+26]); b[hashRef+10] ^= 1; return b },
		"metadata before the file":       put32(metaRef, testFirmwareSize+1),
		"metadata offset wraps":          put32(metaRef, 0xffffffff),
		"metadata header past the end":   put32(metaRef, 15),
		"metadata signature":             put32(metadata, 0),
		"metadata version":               put32(metadata+8, 2),
		"section count past the length":  put32(metadata+12, 8),
		"section count wraps":            put32(metadata+12, 0xffffffff),
		"sections past the end of file":  func(b []byte) []byte { return put32(metadata+4, 0x4000)(put32(metadata+12, 0x500)(b)) },
		"section type":                   put32(section(0, 2), 9),
		"section base not a page":        put32(section(0, 0), 0x800001),
		"section length not whole pages": put32(section(0, 1), 0x9001),
		"section length zero":            put32(section(0, 1), 0),
		"section reaches the firmware":   put32(section(0, 1), 0xfffff000),
		"sections overlap":               put32(section(0, 1), 0xb000),
		"two hash pages":                 put32(section(4, 2), 0x10),
		"hash section of two pages":      func(b []byte) []byte { return put32(section(5, 1), 0x2000)(put32(section(6, 0), 0x812000)(b)) },
		"hash area on another page":      put32(hashRef, 0x811c00),
		"hash area over the page's end":  put32(hashRef+4, 0x401),
		"hash area too small":            put32(hashRef+4, 0xaf),
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			digest, err := PredictSNPLaunch(change(defaultTestFirmware().build(t)), []byte("image"), testSNPShape)
			var malformed *MalformedFirmwareError
			require.ErrorAs(t, err, &malformed)
			assert.NotEmpty(t, malformed.Error())
			assert.Nil(t, digest)
		})
	}
}

func FuzzPredictSNPLaunch(f *testing.F) {
	file, err := os.ReadFile(filepath.Join("testdata", "snp", "firmware.fd"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(file)
	f.Fuzz(func(t *testing.T, firmware []byte) {
		digest, err := PredictSNPLaunch(firmware, []byte("image"), testSNPShape)
		if err == nil {
			assert.Len(t, digest, 48)
			return
		}
		var malformed *MalformedFirmwareError
		var missing *MissingHashPageError
		assert.True(t, errors.As(err, &malformed) || errors.As(err, &missing), "untyped error %v", err)
	})
}
