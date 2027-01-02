package disklessroot

import (
	"crypto"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/seedtrust"
)

func testParams(t *testing.T) BootParams {
	t.Helper()
	params, err := NewBootParams(testManifest(), "http://boot.example.com/data/sets/aarch64-rpi")
	if err != nil {
		t.Fatalf("NewBootParams: %v", err)
	}
	return params
}

func TestNewBootParamsLocatesTheArtifactsBesideTheSet(t *testing.T) {
	params := testParams(t)
	want := BootParams{
		RootFSURL:  "http://boot.example.com/data/sets/aarch64-rpi/" + RootFSFile,
		VerityURL:  "http://boot.example.com/data/sets/aarch64-rpi/" + VerityFile,
		RootHash:   testRootHash,
		Salt:       testSalt,
		RootFSSize: 64 * BlockSize,
		VeritySize: 2 * BlockSize,
	}
	if params != want {
		t.Fatalf("NewBootParams = %+v, want %+v", params, want)
	}
	trailing, err := NewBootParams(testManifest(), "http://boot.example.com/data/sets/aarch64-rpi/")
	if err != nil || trailing != want {
		t.Fatalf("NewBootParams with a trailing slash = %+v, %v", trailing, err)
	}
}

func TestNewBootParamsErrors(t *testing.T) {
	var fieldErr *FieldError
	if _, err := NewBootParams(testManifest(), "ftp://boot.example.com/set"); !errors.As(err, &fieldErr) {
		t.Fatalf("NewBootParams with an ftp base = %v, want a FieldError", err)
	}
	bad := testManifest()
	bad.RootHash = "nope"
	if _, err := NewBootParams(bad, "http://boot.example.com/set"); !errors.As(err, &fieldErr) {
		t.Fatalf("NewBootParams with an invalid manifest = %v, want a FieldError", err)
	}
}

func TestBootParamsArgsRoundTrip(t *testing.T) {
	params := testParams(t)
	args := params.Args()
	if args[0] != ParamBootModel+"="+BootModel {
		t.Fatalf("Args()[0] = %q, want the boot model first", args[0])
	}
	got, ok, err := ParamsFromCmdline("console=ttyS0 " + strings.Join(args, " ") + " quiet")
	if err != nil || !ok {
		t.Fatalf("ParamsFromCmdline(Args()) = %v, %v", ok, err)
	}
	if got != params {
		t.Fatalf("round trip = %+v, want %+v", got, params)
	}
	if got.DataBlocks() != 64 {
		t.Fatalf("DataBlocks() = %d, want 64", got.DataBlocks())
	}
}

// TestParamsFromCmdlineWithSeedTrust: the seed trust parameter beside the
// diskless ones changes neither what is read here nor the pin itself.
func TestParamsFromCmdlineWithSeedTrust(t *testing.T) {
	params := testParams(t)
	digest, err := seedtrust.DigestOfSPKI(crypto.SHA384, []byte("key"))
	if err != nil {
		t.Fatalf("DigestOfSPKI: %v", err)
	}
	pin := seedtrust.Pin{digest}
	cmdline := strings.Join(params.Args(), " ") + " ro " + pin.Arg()

	got, ok, err := ParamsFromCmdline(cmdline)
	if err != nil || !ok {
		t.Fatalf("ParamsFromCmdline(%q) = %v, %v", cmdline, ok, err)
	}
	if got != params {
		t.Fatalf("ParamsFromCmdline = %+v, want %+v", got, params)
	}
	read, err := seedtrust.FromCmdline(cmdline)
	if err != nil || read.Arg() != pin.Arg() {
		t.Fatalf("seedtrust.FromCmdline = %v, %v, want %v", read, err, pin)
	}
}

func TestParamsFromCmdlineWithoutTheBootModelIsNotDiskless(t *testing.T) {
	params := testParams(t)
	// Stray root parameters on a disk node's command line do not make it
	// diskless: only the boot model selects the path.
	stray := strings.Join(params.Args()[1:], " ")
	got, ok, err := ParamsFromCmdline("root=/dev/mapper/root " + stray)
	if err != nil || ok || got != (BootParams{}) {
		t.Fatalf("ParamsFromCmdline without the boot model = %+v, %v, %v", got, ok, err)
	}
}

func TestParamsFromCmdlineErrors(t *testing.T) {
	params := testParams(t)
	valid := params.Args()
	cases := map[string]struct {
		cmdline string
		field   string
	}{
		"duplicate root hash": {
			cmdline: strings.Join(valid, " ") + " " + ParamRootHash + "=" + strings.Repeat("a", 64),
			field:   ParamRootHash,
		},
		"duplicate boot model": {
			cmdline: strings.Join(valid, " ") + " " + ParamBootModel + "=" + BootModel,
			field:   ParamBootModel,
		},
		"unknown boot model": {
			cmdline: ParamBootModel + "=nfs",
			field:   ParamBootModel,
		},
		"missing root hash": {
			cmdline: strings.Join(without(valid, ParamRootHash), " "),
			field:   ParamRootHash,
		},
		"missing rootfs url": {
			cmdline: strings.Join(without(valid, ParamRootFSURL), " "),
			field:   ParamRootFSURL,
		},
		"bad scheme": {
			cmdline: strings.Join(replace(valid, ParamVerityURL, "file:///etc/passwd"), " "),
			field:   ParamVerityURL,
		},
		"no host": {
			cmdline: strings.Join(replace(valid, ParamRootFSURL, "http:///rootfs"), " "),
			field:   ParamRootFSURL,
		},
		"bad salt": {
			cmdline: strings.Join(replace(valid, ParamVeritySalt, "xyz"), " "),
			field:   ParamVeritySalt,
		},
		"size not a number": {
			cmdline: strings.Join(replace(valid, ParamRootFSSize, "lots"), " "),
			field:   ParamRootFSSize,
		},
		"unaligned rootfs size": {
			cmdline: strings.Join(replace(valid, ParamRootFSSize, "4097"), " "),
			field:   ParamRootFSSize,
		},
		"zero verity size": {
			cmdline: strings.Join(replace(valid, ParamVeritySize, "0"), " "),
			field:   ParamVeritySize,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var fieldErr *FieldError
			_, _, err := ParamsFromCmdline(tc.cmdline)
			if !errors.As(err, &fieldErr) || fieldErr.Field != tc.field {
				t.Fatalf("ParamsFromCmdline = %v, want a %s FieldError", err, tc.field)
			}
		})
	}
}

func TestBootModelFromCmdline(t *testing.T) {
	for cmdline, want := range map[string]string{
		"":                     "",
		"root=/dev/sda2 quiet": "",
		"ip=dhcp " + ParamBootModel + "=" + BootModel: BootModel,
	} {
		got, err := BootModelFromCmdline(cmdline)
		if err != nil || got != want {
			t.Fatalf("BootModelFromCmdline(%q) = %q, %v, want %q", cmdline, got, err, want)
		}
	}
	var fieldErr *FieldError
	if _, err := BootModelFromCmdline(ParamBootModel + "=diskless " + ParamBootModel + "=diskless"); !errors.As(err, &fieldErr) {
		t.Fatalf("BootModelFromCmdline with a duplicate = %v, want a FieldError", err)
	}
	if _, err := BootModelFromCmdline(ParamBootModel + "=iscsi"); !errors.As(err, &fieldErr) {
		t.Fatalf("BootModelFromCmdline with an unknown model = %v, want a FieldError", err)
	}
}

func TestBootImage_NetworkRoundTrip(t *testing.T) {
	installed := testParams(t)
	if joined := strings.Join(installed.Args(), " "); strings.Contains(joined, ParamBootImage) {
		t.Fatalf("Args() of an installed image = %q, want no %s", joined, ParamBootImage)
	}

	served := installed
	served.BootImage = BootImageNetwork
	joined := strings.Join(served.Args(), " ")
	if !strings.Contains(" "+joined+" ", " platform_boot_image=network ") {
		t.Fatalf("Args() of a served image = %q, want platform_boot_image=network", joined)
	}
	got, ok, err := ParamsFromCmdline("console=ttyS0 " + joined + " quiet")
	if err != nil || !ok || got != served {
		t.Fatalf("round trip = %+v, %v, %v, want %+v", got, ok, err, served)
	}

	got, ok, err = ParamsFromCmdline(strings.Join(installed.Args(), " "))
	if err != nil || !ok || got.BootImage != "" {
		t.Fatalf("without the parameter = %+v, %v, %v, want no boot image", got, ok, err)
	}
	if image := runBootImageShell(t, joined); image != BootImageNetwork {
		t.Fatalf("platformd_boot_image = %q, want %q", image, BootImageNetwork)
	}
}

// TestBootImage_UnknownValueRefused: Go and the boot scripts agree on every
// value that is not the one word, and neither reads it as an installed image.
func TestBootImage_UnknownValueRefused(t *testing.T) {
	params := testParams(t)
	valid := strings.Join(params.Args(), " ")
	for name, word := range map[string]string{
		"disk":           ParamBootImage + "=disk",
		"empty":          ParamBootImage + "=",
		"no value":       ParamBootImage,
		"another case":   ParamBootImage + "=Network",
		"a longer value": ParamBootImage + "=networkx",
		"quoted":         ParamBootImage + `="network"`,
		"twice":          ParamBootImage + "=network " + ParamBootImage + "=network",
		"two values":     ParamBootImage + "=network " + ParamBootImage + "=disk",
	} {
		t.Run(name, func(t *testing.T) {
			var fieldErr *FieldError
			_, _, err := ParamsFromCmdline(valid + " " + word)
			if !errors.As(err, &fieldErr) || fieldErr.Field != ParamBootImage {
				t.Fatalf("ParamsFromCmdline = %v, want a %s FieldError", err, ParamBootImage)
			}
			if image := runBootImageShell(t, valid+" "+word); image != "unknown" {
				t.Fatalf("platformd_boot_image = %q, want unknown", image)
			}
		})
	}

	params.BootImage = "disk"
	var fieldErr *FieldError
	if err := params.Validate(); !errors.As(err, &fieldErr) || fieldErr.Field != ParamBootImage {
		t.Fatalf("Validate = %v, want a %s FieldError", err, ParamBootImage)
	}
}

func TestBootImageShell_ReadsEveryFile(t *testing.T) {
	const network, installed = "ro platform_boot_image=network", "ro quiet"
	for name, tc := range map[string]struct {
		cmdlines []string
		want     string
	}{
		"no file":                  {nil, "installed"},
		"none has it":              {[]string{installed, installed}, "installed"},
		"the first has it":         {[]string{network, installed}, "network"},
		"the second has it":        {[]string{installed, network}, "network"},
		"tab separated":            {[]string{"ro\tplatform_boot_image=network\tquiet"}, "network"},
		"a longer key":             {[]string{"xplatform_boot_image=network platform_boot_image_x=network"}, "installed"},
		"one of them is not known": {[]string{network, "platform_boot_image=disk"}, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := runBootImageShell(t, tc.cmdlines...); got != tc.want {
				t.Fatalf("platformd_boot_image = %q, want %q", got, tc.want)
			}
		})
	}
}

// runBootImageShell runs platformd_boot_image under /bin/sh on one file per
// command line, and on one that does not exist.
func runBootImageShell(t *testing.T, cmdlines ...string) string {
	t.Helper()
	dir := t.TempDir()
	args := []string{"-c", BootImageShell + `platformd_boot_image "$@"`, "sh", filepath.Join(dir, "missing")}
	for i, cmdline := range cmdlines {
		path := filepath.Join(dir, "cmdline"+strconv.Itoa(i))
		if err := os.WriteFile(path, []byte(cmdline+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, path)
	}
	out, err := exec.Command("/bin/sh", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("platformd_boot_image: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func without(args []string, key string) []string {
	var out []string
	for _, arg := range args {
		if !strings.HasPrefix(arg, key+"=") {
			out = append(out, arg)
		}
	}
	return out
}

func replace(args []string, key, value string) []string {
	out := without(args, key)
	return append(out, key+"="+value)
}
