package diskimage

import (
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	pkgdiskimage "github.com/jeremyhahn/go-trusted-platform/pkg/diskimage"
)

// printedReport returns what printReport writes to stdout for format.
func printedReport(t *testing.T, report *pkgdiskimage.Report, format cli.OutputFormat) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdout")
	require.NoError(t, err)
	defer func() { _ = f.Close() }()

	orig := os.Stdout
	os.Stdout = f
	err = printReport(report, &cli.CommonFlags{OutputFormat: format})
	os.Stdout = orig
	require.NoError(t, err)

	_, err = f.Seek(0, io.SeekStart)
	require.NoError(t, err)
	out, err := io.ReadAll(f)
	require.NoError(t, err)
	return string(out)
}

func TestPrintReport(t *testing.T) {
	esp := pkgdiskimage.Partition{Index: 1, Type: 0x0c, Bootable: true, StartLBA: 2048, Sectors: 4096}
	report := &pkgdiskimage.Report{
		Image: "node.img", SizeBytes: 1 << 30,
		Partitions: []pkgdiskimage.Partition{esp}, ESP: &esp, LUKS2: true,
		ESPFiles: []string{"EFI/BOOT/BOOTAA64.EFI"},
		UKIPath:  "EFI/BOOT/BOOTAA64.EFI", UKIMachine: 0xAA64, UKISigned: true,
		InstallerLUKS: true, ConfigTxt: "arm_64bit=1\n",
	}
	const want = `{"image":"node.img","size_bytes":1073741824,
		"partitions":[{"index":1,"type":12,"bootable":true,"start_lba":2048,"sectors":4096,"size_bytes":2097152}],
		"esp":true,"luks2":true,"installer_luks":true,"provisioned":false,
		"uki":{"path":"EFI/BOOT/BOOTAA64.EFI","machine":43620,"signed":true},
		"config_txt":"arm_64bit=1\n","esp_files":["EFI/BOOT/BOOTAA64.EFI"]}`

	assert.JSONEq(t, want, printedReport(t, report, cli.OutputFormatJSON))
	assert.YAMLEq(t, want, printedReport(t, report, cli.OutputFormatYAML))
	assert.Equal(t, report.String(), printedReport(t, report, cli.OutputFormatTable))
}

func TestPrintReport_EmptyImage(t *testing.T) {
	assert.JSONEq(t, `{"image":"empty.img","size_bytes":0,"partitions":[],"esp":false,"luks2":false,
		"installer_luks":false,"provisioned":false,"esp_files":[]}`,
		printedReport(t, &pkgdiskimage.Report{Image: "empty.img"}, cli.OutputFormatJSON))
}
