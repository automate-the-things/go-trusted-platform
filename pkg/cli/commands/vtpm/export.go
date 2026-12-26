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
	"io"
	"os"
	"path/filepath"
	"syscall"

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

	// The only look at the output path: a symbolic link that appears there
	// later is not followed.
	target, err := findExportTarget(output, overwrite)
	if errors.As(err, &ErrOutputFileExists{}) {
		return err
	}
	if err != nil {
		return ErrCreateOutputFileFailed{Path: output, Reason: err.Error()}
	}

	base, err := cli.NewBaseCommand(flags)
	if err != nil {
		return ErrDaemonConnectionRequired{Err: err}
	}
	defer base.Close()

	sdkClient := vtpmsvc.NewClientFromGRPC(base.Client().VTPM())

	printer := base.Printer()

	sink, err := openExportSink(target, overwrite)
	if err != nil {
		return ErrCreateOutputFileFailed{Path: output, Reason: err.Error()}
	}

	if err := sdkClient.ExportBundleDomain(base.Context(), bundleID, sink.file); err != nil {
		return ErrExportBundleFailed{Reason: errors.Join(err, sink.abort()).Error()}
	}
	totalBytes, err := sink.commit()
	if errors.As(err, &ErrOutputFileExists{}) {
		return err
	}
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
	// dest is where commit publishes file; empty when file is the
	// destination itself (a device or a pipe).
	dest string
	// overwrite lets commit replace a file at dest.
	overwrite bool
	// link is os.Link, a field so a test can stand in for a filesystem
	// without hard links.
	link func(oldname, newname string) error
	// chown is os.Chown, a field so a test can stand in for a caller that may
	// not give the archive the owner of the file it replaces.
	chown func(name string, uid, gid int) error
	// copyACL is copyAccessACL, a field so a test can stand in for an ACL
	// that cannot be read or set.
	copyACL func(from, to string) error
}

// exportTarget is where an export goes, as findExportTarget found it.
type exportTarget struct {
	path string
	// direct is set for a path that exists and is not a regular file (a
	// device or a pipe): the archive is written to it, and not put there.
	direct bool
}

// findExportTarget looks at output and returns the file an export to it
// writes. A symbolic link that is there is followed, so the file it names is
// created or replaced, and not the link; where nothing is there, only the
// directory of output is resolved. Without overwrite an output that exists is
// ErrOutputFileExists.
func findExportTarget(output string, overwrite bool) (exportTarget, error) {
	if _, err := os.Lstat(output); errors.Is(err, os.ErrNotExist) {
		_, path, err := resolveDir(output)
		return exportTarget{path: path}, err
	} else if err != nil {
		return exportTarget{}, err
	}
	info, err := os.Stat(output)
	switch {
	case err == nil && !overwrite:
		return exportTarget{}, ErrOutputFileExists{Path: output}
	case err == nil && !info.Mode().IsRegular():
		return exportTarget{path: output, direct: true}, nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return exportTarget{}, err
	}
	path, err := resolveOutput(output)
	return exportTarget{path: path}, err
}

// openExportSink opens the sink for target: the target itself when it is
// written directly, or a temporary file (mode 0600) in its directory. It
// follows no symbolic link at a target that is not written directly.
func openExportSink(target exportTarget, overwrite bool) (*exportSink, error) {
	if target.direct {
		file, err := os.OpenFile(target.path, os.O_WRONLY, 0)
		if err != nil {
			return nil, err
		}
		return &exportSink{file: file}, nil
	}
	file, err := os.CreateTemp(filepath.Dir(target.path), "."+filepath.Base(target.path)+".*")
	if err != nil {
		return nil, err
	}
	return &exportSink{
		file:      file,
		dest:      target.path,
		overwrite: overwrite,
		link:      os.Link,
		chown:     os.Chown,
		copyACL:   copyAccessACL,
	}, nil
}

// resolveDir returns the directory of path with its symbolic links followed,
// and path in that directory; it does not look at path itself.
func resolveDir(path string) (dir, resolved string, err error) {
	// Split, unlike Dir, keeps a ".." after a linked directory for
	// EvalSymlinks to resolve.
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return "", "", err
	}
	return dir, filepath.Join(dir, base), nil
}

// maxOutputLinks bounds the symbolic links resolveOutput follows, as the
// kernel bounds them for an open.
const maxOutputLinks = 40

// resolveOutput returns the path of the file that opening output would open
// or create: it follows output while it is a symbolic link, also to a file
// that does not exist, which filepath.EvalSymlinks refuses.
func resolveOutput(output string) (string, error) {
	path := output
	for range maxOutputLinks {
		dir, resolved, err := resolveDir(path)
		if err != nil {
			return "", err
		}
		path = resolved
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return path, nil
		}
		target, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = dir + string(filepath.Separator) + target
		}
		path = target
	}
	return "", &os.PathError{Op: "resolve", Path: output, Err: syscall.ELOOP}
}

// commit closes the archive, publishes it at its destination and returns its
// size. Without overwrite a file created at the destination since the sink
// was opened is kept, and commit returns ErrOutputFileExists. The temporary
// file is removed in every case.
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
	publish := s.publishNew
	if s.overwrite {
		publish = s.replace
	}
	if err := errors.Join(publish(), s.remove()); err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// replace puts the closed archive at dest, over any file there. The archive
// takes the owner, group, access ACL and permission bits of the regular file
// it replaces; a new archive keeps mode 0600. The owner and group come first,
// so the permission bits never open the archive to another group, and the ACL
// comes before the permission bits, which would bring back the users that the
// temporary file inherited from its directory. Where the owner, group or ACL
// cannot be set, the archive is written into the existing file instead.
func (s *exportSink) replace() error {
	old, err := os.Lstat(s.dest)
	if errors.Is(err, os.ErrNotExist) {
		return os.Rename(s.file.Name(), s.dest)
	}
	if err != nil {
		return err
	}
	if !old.Mode().IsRegular() {
		return os.Rename(s.file.Name(), s.dest)
	}
	owner, ok := old.Sys().(*syscall.Stat_t)
	if !ok {
		return s.writeInPlace()
	}
	err = s.chown(s.file.Name(), int(owner.Uid), int(owner.Gid))
	if errors.Is(err, os.ErrPermission) {
		return s.writeInPlace()
	}
	if err != nil {
		return err
	}
	if err := s.copyACL(s.dest, s.file.Name()); err != nil {
		return s.writeInPlace()
	}
	if err := os.Chmod(s.file.Name(), old.Mode().Perm()); err != nil {
		return err
	}
	return os.Rename(s.file.Name(), s.dest)
}

// writeInPlace writes the closed archive into the file at dest, which keeps
// its owner, group and mode. The closed archive is opened first, so one that
// cannot be read leaves the file at dest as it was. Unlike a rename it is not
// atomic: a failed write leaves a partial archive.
func (s *exportSink) writeInPlace() error {
	src, err := os.Open(s.file.Name())
	if err != nil {
		return err
	}
	dst, err := os.OpenFile(s.dest, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.Join(err, src.Close())
	}
	return copyAndClose(dst, src)
}

// publishNew puts the closed archive at dest only when nothing is there: a
// hard link never replaces a file. On a filesystem that has no hard links the
// archive is copied into a file that only this call can have created.
func (s *exportSink) publishNew() error {
	err := s.link(s.file.Name(), s.dest)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrExist) {
		err = s.copyToNew()
	}
	if errors.Is(err, os.ErrExist) {
		return ErrOutputFileExists{Path: s.dest}
	}
	return err
}

// copyToNew copies the closed archive into a new file at dest, and removes
// that file when the copy fails.
func (s *exportSink) copyToNew() error {
	src, err := os.Open(s.file.Name())
	if err != nil {
		return err
	}
	dst, err := os.OpenFile(s.dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.Join(err, src.Close())
	}
	if err := copyAndClose(dst, src); err != nil {
		return errors.Join(err, os.Remove(s.dest))
	}
	return nil
}

// copyAndClose copies src into dst and closes both.
func copyAndClose(dst, src *os.File) error {
	_, err := io.Copy(dst, src)
	return errors.Join(err, src.Close(), dst.Close())
}

// abort closes and discards an archive that was not committed.
func (s *exportSink) abort() error {
	return errors.Join(s.file.Close(), s.remove())
}

// remove deletes the temporary file, if it was not renamed into place; a
// destination written directly stays.
func (s *exportSink) remove() error {
	if s.dest == "" {
		return nil
	}
	if err := os.Remove(s.file.Name()); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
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
