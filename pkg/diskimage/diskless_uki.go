package diskimage

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"
	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uki"
)

// DisklessUKIFile is the name of a media set's diskless boot image.
const DisklessUKIFile = "diskless.efi"

// DisklessUKIOptions are what a diskless node's boot image is made from.
type DisklessUKIOptions struct {
	// Boot are the files the image is put together from.
	Boot DisklessBootParts
	// Manifest is the identity of the root the image boots.
	Manifest disklessroot.Manifest
	// BaseURL is the media set's directory on the boot server.
	BaseURL string
	// ConsoleArgs are the consoles of the machines the set is for.
	ConsoleArgs string
	// Architecture is the machines' architecture.
	Architecture uki.Architecture
	// Signer signs with the Secure Boot DB key.
	Signer authenticode.Authenticode
	// Output is the image's path.
	Output string
	// Logger may be nil: the default logger.
	Logger *logging.Logger
}

// BuildDisklessUKI makes the image a diskless node boots over the network: a
// unified kernel image whose signed command line states the verified root. The
// kernel inside is signed as well, since U-Boot checks it on its own. It runs
// on the host, where the signer is; the output appears only when it is signed.
func BuildDisklessUKI(opts DisklessUKIOptions) error {
	if opts.Signer == nil {
		return &DisklessUKISignerError{}
	}
	cmdline, err := disklessCmdline(opts.Manifest, opts.BaseURL, opts.ConsoleArgs)
	if err != nil {
		return &DisklessUKIError{Step: "stating the root on the command line", Err: err}
	}
	release, err := os.ReadFile(opts.Boot.OSRelease)
	if err != nil {
		return &DisklessUKIError{Step: "reading the release file", Err: err}
	}
	// The unsigned files stay out of the output's directory, which is served.
	work, err := os.MkdirTemp("", "diskless-uki-")
	if err != nil {
		return &DisklessUKIError{Step: "creating the work directory", Err: err}
	}
	defer os.RemoveAll(work)

	kernel := filepath.Join(work, "kernel.efi")
	if err := uki.SignKernel(opts.Boot.Kernel, kernel, opts.Signer); err != nil {
		return &DisklessUKIError{Step: "signing the kernel", Err: err}
	}
	image, err := uki.FromFiles(kernel, opts.Boot.Initramfs, cmdline)
	if err != nil {
		return &DisklessUKIError{Step: "opening the boot parts", Err: err}
	}
	defer image.Close()
	stub, err := os.Open(opts.Boot.Stub)
	if err != nil {
		return &DisklessUKIError{Step: "opening the EFI stub", Err: err}
	}
	image.Stub = stub
	image.OSRelease = string(release)

	logger := opts.Logger
	if logger == nil {
		logger = logging.DefaultLogger()
	}
	builder := uki.NewBuilder(logger)
	if err := builder.SetArchitecture(string(opts.Architecture)); err != nil {
		return &DisklessUKIError{Step: "setting the architecture", Err: err}
	}
	unsigned := filepath.Join(work, "unsigned.efi")
	if err := builder.BuildFile(image, unsigned); err != nil {
		return &DisklessUKIError{Step: "putting the image together", Err: err}
	}
	if err := opts.Signer.SignFile(unsigned, opts.Output); err != nil {
		return &DisklessUKIError{Step: "signing the image", Err: err}
	}
	return nil
}

// disklessCmdline is the image's command line: the root, read-only, and the
// consoles. It is read back as the initrd reads it, so an address or a console
// argument that would add or change a parameter is refused.
func disklessCmdline(m disklessroot.Manifest, baseURL, consoleArgs string) (string, error) {
	params, err := disklessroot.NewBootParams(m, baseURL)
	if err != nil {
		return "", err
	}
	params.BootImage = disklessroot.BootImageNetwork
	args := append(params.Args(), "ro")
	args = append(args, strings.Fields(consoleArgs)...)
	cmdline := strings.Join(args, " ")
	read, _, err := disklessroot.ParamsFromCmdline(cmdline)
	if err != nil {
		return "", err
	}
	if read != params {
		return "", DisklessRootInputError{Field: "boot server address", Reason: "holds white space"}
	}
	return cmdline, nil
}

// BuildDisklessUKI makes the signed boot image of root at output, with the
// staged media's DB signer. baseURL is where the boot server serves the set.
func (s *StagedMedia) BuildDisklessUKI(root *DisklessRoot, baseURL, consoleArgs, output string) error {
	if s.SecureBoot == nil || s.SecureBoot.DB == nil {
		return &DisklessUKISignerError{}
	}
	return BuildDisklessUKI(DisklessUKIOptions{
		Boot:         root.Boot,
		Manifest:     root.Manifest,
		BaseURL:      baseURL,
		ConsoleArgs:  consoleArgs,
		Architecture: s.Target.Architecture(),
		Signer:       s.SecureBoot.DB,
		Output:       output,
		Logger:       s.config.Logger,
	})
}
