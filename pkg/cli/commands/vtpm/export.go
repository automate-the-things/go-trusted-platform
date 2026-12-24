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

package vtpm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	vtpmsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/vtpm"
)

// newExportCommand creates the export subcommand for exporting bundles
func newExportCommand(getFlags func() *cli.CommonFlags) *cobra.Command {
	var (
		output    string
		overwrite bool
	)

	cmd := &cobra.Command{
		Use:   "export [bundle-id]",
		Short: "Export a vTPM bundle to archive",
		Long: `Export a vTPM bundle to a tar.gz archive for distribution.

The archive contains:
- manifest.json with metadata and checksums
- TPM state files
- OVMF NVRAM
- Secure Boot keys (if enabled)

The archive can be imported on another system using the import command.

Examples:
  # Export bundle with default filename
  platformctl vtpm export bundle-123

  # Export bundle to specific file
  platformctl vtpm export bundle-123 --output my-bundle.vtpm.tar.gz

  # Overwrite existing file
  platformctl vtpm export bundle-123 --output existing.tar.gz --overwrite`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			flags := getFlags()
			return runExport(flags, args[0], output, overwrite)
		},
	}

	cmd.Flags().StringVarP(&output, "output", "o", "", "output file path (default: bundle-{id}.vtpm.tar.gz)")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "overwrite existing output file")

	return cmd
}

// runExport executes the export command
func runExport(flags *cli.CommonFlags, bundleID string, output string, overwrite bool) error {
	// Validate bundle ID is provided
	if bundleID == "" {
		return ErrMissingRequiredFlag{Flag: "bundle-id"}
	}

	// Default output filename
	if output == "" {
		output = fmt.Sprintf("bundle-%s.vtpm.tar.gz", bundleID)
	}

	// Check if output file exists
	if !overwrite {
		if _, err := os.Stat(output); err == nil {
			return ErrOutputFileExists{Path: output}
		}
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return ErrDaemonConnectionRequired{Err: err}
	}
	defer base.Close()

	sdkClient := vtpmsvc.NewClientFromGRPC(base.Client().VTPM())

	printer := base.Printer()

	sink, err := openExportSink(output)
	if err != nil {
		return ErrCreateOutputFileFailed{Path: output, Reason: err.Error()}
	}

	if err := sdkClient.ExportBundleDomain(base.Context(), bundleID, sink.file); err != nil {
		return ErrExportBundleFailed{Reason: errors.Join(err, sink.abort()).Error()}
	}
	totalBytes, err := sink.commit()
	if err != nil {
		return ErrExportBundleFailed{Reason: err.Error()}
	}

	switch flags.OutputFormat {
	case cli.OutputFormatJSON, cli.OutputFormatYAML:
		result := map[string]interface{}{
			"bundle_id": bundleID,
			"output":    output,
			"size":      totalBytes,
		}
		return printer.Print(result)

	case cli.OutputFormatTable:
		printer.PrintSuccess(fmt.Sprintf("Bundle exported successfully: %s", output))
		printer.PrintKeyValue("Bundle ID", bundleID)
		printer.PrintKeyValue("Output File", output)
		printer.PrintKeyValue("Size", formatBytes(totalBytes))
		return nil

	default:
		return cli.ErrInvalidOutputFormat{Format: string(flags.OutputFormat)}
	}
}

// exportSink receives an exported archive. The archive reaches its
// destination only on commit, so a refused export leaves a file already
// there as it was.
type exportSink struct {
	file *os.File
	// dest is where commit renames file to; empty when file is the
	// destination itself (a device or a pipe).
	dest string
}

// openExportSink opens the sink for output: a temporary file (mode 0600) in
// the destination's directory, or output itself when it exists and is not a
// regular file. A symbolic link is followed, so the file it names is replaced
// and not the link.
func openExportSink(output string) (*exportSink, error) {
	dest := output
	info, err := os.Stat(output)
	switch {
	case err == nil && !info.Mode().IsRegular():
		file, err := os.OpenFile(output, os.O_WRONLY, 0)
		if err != nil {
			return nil, err
		}
		return &exportSink{file: file}, nil
	case err == nil:
		if dest, err = filepath.EvalSymlinks(output); err != nil {
			return nil, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	file, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".*")
	if err != nil {
		return nil, err
	}
	return &exportSink{file: file, dest: dest}, nil
}

// commit closes the archive, renames it into place and returns its size. On
// an error the temporary file is removed and the destination is unchanged.
func (s *exportSink) commit() (int64, error) {
	info, err := s.file.Stat()
	if err != nil {
		return 0, errors.Join(err, s.abort())
	}
	if err := s.file.Close(); err != nil {
		return 0, errors.Join(err, s.remove())
	}
	if s.dest == "" {
		return info.Size(), nil
	}
	if err := os.Rename(s.file.Name(), s.dest); err != nil {
		return 0, errors.Join(err, s.remove())
	}
	return info.Size(), nil
}

// abort closes and discards an archive that was not committed.
func (s *exportSink) abort() error {
	return errors.Join(s.file.Close(), s.remove())
}

// remove deletes the temporary file; a destination written directly stays.
func (s *exportSink) remove() error {
	if s.dest == "" {
		return nil
	}
	return os.Remove(s.file.Name())
}

// formatBytes formats bytes in human readable format
func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}
