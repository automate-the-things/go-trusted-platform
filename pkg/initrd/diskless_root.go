package initrd

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
)

const (
	defaultDisklessWorkDir   = "/run/platform/diskless-root"
	defaultDisklessRootMount = "/sysroot"
	defaultDisklessMapper    = "platform-root"
	// disklessMapperDir is where device-mapper publishes the verity target.
	disklessMapperDir = "/dev/mapper"
	// defaultDisklessOverlaySize caps the tmpfs that takes the node's runtime
	// writes. A tmpfs size is a ceiling, not a reservation; without one a
	// runaway writer fills RAM until the kernel kills platformd.
	defaultDisklessOverlaySize = "25%"
	// disklessFetchTimeout bounds one artifact download end to end, and
	// disklessConnectTimeout the connect, TLS and response-header phases, so
	// a boot server that stops answering fails the boot instead of hanging it.
	disklessFetchTimeout   = 10 * time.Minute
	disklessConnectTimeout = 30 * time.Second
)

// DisklessRunner runs host commands needed in the initramfs.
type DisklessRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// DisklessRootConfig describes a stateless HTTP root protected by dm-verity.
// Params come from the signed UKI command line; the rest are local defaults.
type DisklessRootConfig struct {
	Params      disklessroot.BootParams
	WorkDir     string
	RootMount   string
	Mapper      string
	OverlaySize string
	Client      *http.Client
	Runner      DisklessRunner
}

// DisklessRootMount describes the mounted stateless root.
type DisklessRootMount struct {
	RootFSPath string
	VerityPath string
	DataLoop   string
	HashLoop   string
	MapperPath string
	LowerDir   string
	RootMount  string
}

// DisklessFetchError reports a failed image fetch.
type DisklessFetchError struct {
	URL string
	Err error
}

func (e *DisklessFetchError) Error() string {
	return "diskless root: fetch " + e.URL + ": " + e.Err.Error()
}

func (e *DisklessFetchError) Unwrap() error {
	return e.Err
}

// DisklessHTTPStatusError reports a non-success image fetch response.
type DisklessHTTPStatusError struct {
	Status string
}

func (e *DisklessHTTPStatusError) Error() string {
	return "unexpected HTTP status " + e.Status
}

// DisklessSizeError reports an artifact whose length is not the signed size:
// a truncated download, or a server sending more than the node agreed to hold
// in RAM.
type DisklessSizeError struct {
	URL  string
	Want int64
	Got  int64
}

func (e *DisklessSizeError) Error() string {
	return "diskless root: " + e.URL + ": got " + strconv.FormatInt(e.Got, 10) +
		" bytes, the signed size is " + strconv.FormatInt(e.Want, 10)
}

// DisklessCommandError reports a failed initramfs command.
type DisklessCommandError struct {
	Step   string
	Err    error
	Output string
}

func (e *DisklessCommandError) Error() string {
	msg := "diskless root: " + e.Step + ": " + e.Err.Error()
	if e.Output != "" {
		msg += ": " + e.Output
	}
	return msg
}

func (e *DisklessCommandError) Unwrap() error {
	return e.Err
}

// MountDisklessRoot fetches the root image and its hash tree into RAM, opens
// them through dm-verity under the signed root hash, mounts the verified
// squashfs read-only and overlays it with a size-capped tmpfs at RootMount.
// Nothing is mounted unless dm-verity accepted the image; on any failure every
// step already taken is undone, newest first.
func MountDisklessRoot(ctx context.Context, cfg DisklessRootConfig) (*DisklessRootMount, error) {
	cfg.withDefaults()
	params := cfg.Params
	if err := params.Validate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o700); err != nil {
		return nil, &WrappedError{Msg: "create diskless work directory", Err: err}
	}
	root := verityRoot{
		run:         cfg.Runner,
		workDir:     cfg.WorkDir,
		rootMount:   cfg.RootMount,
		mapper:      cfg.Mapper,
		overlaySize: cfg.OverlaySize,
		hash:        disklessroot.HashAlgorithm,
		rootHash:    params.RootHash,
		salt:        params.Salt,
		dataBlocks:  params.DataBlocks(),
	}
	result := &DisklessRootMount{
		RootFSPath: filepath.Join(cfg.WorkDir, disklessroot.RootFSFile),
		VerityPath: filepath.Join(cfg.WorkDir, disklessroot.VerityFile),
		MapperPath: root.mapperPath(),
		LowerDir:   root.lowerDir(),
		RootMount:  cfg.RootMount,
	}

	// Cleanups run on a context that outlives a cancelled boot context, or a
	// timed-out fetch would leave its loop devices behind.
	cleanupCtx := context.WithoutCancel(ctx)
	run := cfg.Runner
	var undo []func()
	mounted := false
	defer func() {
		if mounted {
			return
		}
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}()

	undo = append(undo, func() { removeDisklessArtifacts(result.RootFSPath, result.VerityPath) })
	if err := fetchDiskless(ctx, cfg.Client, params.RootFSURL, result.RootFSPath, params.RootFSSize); err != nil {
		return nil, err
	}
	if err := fetchDiskless(ctx, cfg.Client, params.VerityURL, result.VerityPath, params.VeritySize); err != nil {
		return nil, err
	}

	var err error
	if result.DataLoop, err = runDiskless(ctx, run, "attach the root image", "losetup", "--find", "--show", "--read-only", result.RootFSPath); err != nil {
		return nil, err
	}
	undo = append(undo, func() { disklessCleanup(cleanupCtx, run, "losetup", "-d", result.DataLoop) })
	if result.HashLoop, err = runDiskless(ctx, run, "attach the hash tree", "losetup", "--find", "--show", "--read-only", result.VerityPath); err != nil {
		return nil, err
	}
	undo = append(undo, func() { disklessCleanup(cleanupCtx, run, "losetup", "-d", result.HashLoop) })

	root.dataDev, root.hashDev = result.DataLoop, result.HashLoop
	if err := root.mount(ctx); err != nil {
		return nil, err
	}
	mounted = true
	return result, nil
}

func (c *DisklessRootConfig) withDefaults() {
	if c.WorkDir == "" {
		c.WorkDir = defaultDisklessWorkDir
	}
	if c.RootMount == "" {
		c.RootMount = defaultDisklessRootMount
	}
	if c.Mapper == "" {
		c.Mapper = defaultDisklessMapper
	}
	if c.OverlaySize == "" {
		c.OverlaySize = defaultDisklessOverlaySize
	}
	if c.Client == nil {
		c.Client = newDisklessClient()
	}
	if c.Runner == nil {
		c.Runner = runDisklessCommand
	}
}

// newDisklessClient is the artifact client: no proxy from the environment,
// and every phase of the exchange bounded.
func newDisklessClient() *http.Client {
	return &http.Client{
		Timeout: disklessFetchTimeout,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: disklessConnectTimeout}).DialContext,
			TLSHandshakeTimeout:   disklessConnectTimeout,
			ResponseHeaderTimeout: disklessConnectTimeout,
		},
	}
}

// fetchDiskless downloads exactly size bytes from rawURL into dest. It never
// reads more than one byte past the signed size, so a hostile or broken server
// cannot fill RAM, and a short body is an error rather than a smaller image.
func fetchDiskless(ctx context.Context, client *http.Client, rawURL, dest string, size int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return &DisklessFetchError{URL: rawURL, Err: err}
	}
	resp, err := client.Do(req)
	if err != nil {
		return &DisklessFetchError{URL: rawURL, Err: err}
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			fmt.Fprintf(os.Stderr, "[DISKLESS] WARNING: close fetch body: %v\n", closeErr)
		}
	}()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return &DisklessFetchError{URL: rawURL, Err: &DisklessHTTPStatusError{Status: resp.Status}}
	}
	if resp.ContentLength >= 0 && resp.ContentLength != size {
		return &DisklessSizeError{URL: rawURL, Want: size, Got: resp.ContentLength}
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return &DisklessFetchError{URL: rawURL, Err: err}
	}
	written, copyErr := io.Copy(out, io.LimitReader(resp.Body, size+1))
	closeErr := out.Close()
	if copyErr != nil {
		return &DisklessFetchError{URL: rawURL, Err: copyErr}
	}
	if closeErr != nil {
		return &DisklessFetchError{URL: rawURL, Err: closeErr}
	}
	if written != size {
		return &DisklessSizeError{URL: rawURL, Want: size, Got: written}
	}
	return nil
}

func runDisklessCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func runDiskless(ctx context.Context, run DisklessRunner, step, name string, args ...string) (string, error) {
	out, err := run(ctx, name, args...)
	if err != nil {
		return "", &DisklessCommandError{Step: step, Err: err, Output: strings.TrimSpace(string(out))}
	}
	return strings.TrimSpace(string(out)), nil
}

// disklessCleanup undoes one step of a failed mount. It cannot fail the boot
// any further than it already has, so a failure is reported, not returned.
func disklessCleanup(ctx context.Context, run DisklessRunner, name string, args ...string) {
	if out, err := run(ctx, name, args...); err != nil {
		fmt.Fprintf(os.Stderr, "[DISKLESS] WARNING: cleanup %s %s: %v: %s\n", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
}

// removeDisklessArtifact frees the RAM a fetched artifact holds. An artifact
// never fetched is already gone, so its absence is not an error.
func removeDisklessArtifact(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return &WrappedError{Msg: "remove " + path, Err: err}
	}
	return nil
}

// removeDisklessArtifacts undoes the fetches of a failed mount. Like any
// cleanup it cannot fail the boot further, so a failure is reported and the
// remaining artifacts are still removed.
func removeDisklessArtifacts(paths ...string) {
	for _, path := range paths {
		if err := removeDisklessArtifact(path); err != nil {
			fmt.Fprintf(os.Stderr, "[DISKLESS] WARNING: %v\n", err)
		}
	}
}
