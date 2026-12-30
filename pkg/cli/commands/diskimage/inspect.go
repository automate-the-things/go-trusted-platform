package diskimage

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	pkgdiskimage "github.com/jeremyhahn/go-trusted-platform/pkg/diskimage"
)

func newInspectCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "inspect IMAGE",
		Short: "Report an image's partitions, EFI partition contents and UKI",
		Long: `Inspect a factory disk image without mounting it.

Reads the MBR and the LUKS2 header in Go and lists the EFI partition with
mtools (mdir/mcopy must be installed), reporting the UKI's machine type and
whether it carries an Authenticode signature, whether tpm2/installer.luks is
still present (first boot not yet taken), and the Raspberry Pi config.txt.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			report, err := pkgdiskimage.Inspect(context.Background(), args[0], nil)
			if err != nil {
				return err
			}
			return printReport(report, getFlags())
		},
	}
}

// inspectResult is what "diskimage inspect" prints with --output json or yaml.
type inspectResult struct {
	Image      string            `json:"image"`
	SizeBytes  int64             `json:"size_bytes"`
	Partitions []partitionResult `json:"partitions"`
	// ESP is true when partition 1 is an EFI system partition.
	ESP           bool       `json:"esp"`
	LUKS2         bool       `json:"luks2"`
	InstallerLUKS bool       `json:"installer_luks"`
	Provisioned   bool       `json:"provisioned"`
	UKI           *ukiResult `json:"uki,omitempty"`
	ConfigTxt     string     `json:"config_txt,omitempty"`
	ESPFiles      []string   `json:"esp_files"`
}

// partitionResult is one MBR partition. Type and the UKI's machine are
// numbers, as they are in the MBR and the COFF header.
type partitionResult struct {
	Index     int    `json:"index"`
	Type      byte   `json:"type"`
	Bootable  bool   `json:"bootable"`
	StartLBA  uint32 `json:"start_lba"`
	Sectors   uint32 `json:"sectors"`
	SizeBytes int64  `json:"size_bytes"`
}

type ukiResult struct {
	Path    string `json:"path"`
	Machine uint16 `json:"machine"`
	Signed  bool   `json:"signed"`
}

// printReport prints report as text, or as JSON or YAML when the caller asked
// for it.
func printReport(report *pkgdiskimage.Report, flags *cli.CommonFlags) error {
	if flags.OutputFormat != cli.OutputFormatJSON && flags.OutputFormat != cli.OutputFormatYAML {
		fmt.Print(report.String())
		return nil
	}
	result := inspectResult{
		Image:         report.Image,
		SizeBytes:     report.SizeBytes,
		Partitions:    make([]partitionResult, 0, len(report.Partitions)),
		ESP:           report.ESP != nil,
		LUKS2:         report.LUKS2,
		InstallerLUKS: report.InstallerLUKS,
		Provisioned:   report.Provisioned,
		ConfigTxt:     report.ConfigTxt,
		ESPFiles:      append([]string{}, report.ESPFiles...),
	}
	for _, p := range report.Partitions {
		result.Partitions = append(result.Partitions, partitionResult{
			Index:     p.Index,
			Type:      p.Type,
			Bootable:  p.Bootable,
			StartLBA:  p.StartLBA,
			Sectors:   p.Sectors,
			SizeBytes: p.SizeBytes(),
		})
	}
	if report.UKIPath != "" {
		result.UKI = &ukiResult{Path: report.UKIPath, Machine: report.UKIMachine, Signed: report.UKISigned}
	}
	return cli.NewPrinter(flags.OutputFormat, flags.NoColor).Print(result)
}
