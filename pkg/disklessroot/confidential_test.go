package disklessroot

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testConfidentialParams(t *testing.T) ConfidentialParams {
	t.Helper()
	params, err := NewConfidentialParams(testManifest())
	if err != nil {
		t.Fatalf("NewConfidentialParams: %v", err)
	}
	return params
}

func TestConfidentialParams_RoundTrip(t *testing.T) {
	params := testConfidentialParams(t)
	want := ConfidentialParams{
		Hash:       "sha256",
		RootHash:   testRootHash,
		Salt:       testSalt,
		RootFSSize: 64 * BlockSize,
		VeritySize: 2 * BlockSize,
	}
	if params != want {
		t.Fatalf("NewConfidentialParams = %+v, want %+v", params, want)
	}
	args := params.Args()
	if args[0] != "platform_boot_model=confidential" {
		t.Fatalf("Args()[0] = %q, want the boot model first", args[0])
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, " platform_verity_hash=sha256") {
		t.Fatalf("Args() = %q, want the hash stated", joined)
	}
	got, ok, err := ConfidentialParamsFromCmdline("console=ttyS0 " + joined + " quiet")
	if err != nil || !ok || got != params {
		t.Fatalf("round trip = %+v, %v, %v, want %+v", got, ok, err, params)
	}
	got, ok, err = ConfidentialParamsFromCmdline(strings.Join(without(args, ParamVerityHash), " "))
	if err != nil || !ok || got != params {
		t.Fatalf("without the hash = %+v, %v, %v, want the default sha256", got, ok, err)
	}
}

// TestConfidentialParams_AddressRefused: the root of a confidential guest is
// on its disks, so nothing on the line may say where to fetch one.
func TestConfidentialParams_AddressRefused(t *testing.T) {
	valid := strings.Join(testConfidentialParams(t).Args(), " ")
	for name, tc := range map[string]struct{ word, field string }{
		"root image":     {"platform_rootfs_url=http://boot.example.com/r", ParamRootFSURL},
		"hash tree":      {"platform_verity_url=http://boot.example.com/v", ParamVerityURL},
		"empty address":  {"platform_rootfs_url=", ParamRootFSURL},
		"no value":       {"platform_verity_url", ParamVerityURL},
		"block export":   {"platform_nbd_server=192.0.2.1:10809", paramNBDServer},
		"served by boot": {"platform_boot_image=network", ParamBootImage},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok, err := ConfidentialParamsFromCmdline(valid + " " + tc.word)
			var fieldErr *FieldError
			if !errors.As(err, &fieldErr) || fieldErr.Field != tc.field || !ok || got != (ConfidentialParams{}) {
				t.Fatalf("ConfidentialParamsFromCmdline = %+v, %v, %v, want a %s FieldError", got, ok, err, tc.field)
			}
		})
	}
}

func TestConfidentialParams_UnknownHashRefused(t *testing.T) {
	args := testConfidentialParams(t).Args()
	for _, hash := range []string{"sha1", "md5", "SHA256", "sha256-generic", ""} {
		var fieldErr *FieldError
		_, _, err := ConfidentialParamsFromCmdline(strings.Join(replace(args, ParamVerityHash, hash), " "))
		if !errors.As(err, &fieldErr) || fieldErr.Field != ParamVerityHash {
			t.Fatalf("hash %q = %v, want a %s FieldError", hash, err, ParamVerityHash)
		}
	}
}

func TestConfidentialParams_Errors(t *testing.T) {
	args := testConfidentialParams(t).Args()
	joined := strings.Join(args, " ")
	for name, tc := range map[string]struct{ cmdline, field string }{
		"no root hash":         {strings.Join(without(args, ParamRootHash), " "), ParamRootHash},
		"no salt":              {strings.Join(without(args, ParamVeritySalt), " "), ParamVeritySalt},
		"no root size":         {strings.Join(without(args, ParamRootFSSize), " "), ParamRootFSSize},
		"no tree size":         {strings.Join(without(args, ParamVeritySize), " "), ParamVeritySize},
		"unaligned root size":  {strings.Join(replace(args, ParamRootFSSize, "4097"), " "), ParamRootFSSize},
		"two hashes":           {joined + " " + ParamVerityHash + "=sha256", ParamVerityHash},
		"two root hashes":      {joined + " " + ParamRootHash + "=" + testRootHash, ParamRootHash},
		"a second boot model":  {joined + " " + ParamBootModel + "=" + BootModel, ParamBootModel},
		"a first boot model":   {ParamBootModel + "=" + BootModel + " " + joined, ParamBootModel},
		"the same model twice": {joined + " " + ParamBootModel + "=" + BootModelConfidential, ParamBootModel},
	} {
		t.Run(name, func(t *testing.T) {
			var fieldErr *FieldError
			_, ok, err := ConfidentialParamsFromCmdline(tc.cmdline)
			if !ok || !errors.As(err, &fieldErr) || fieldErr.Field != tc.field {
				t.Fatalf("ConfidentialParamsFromCmdline = %v, %v, want a %s FieldError", ok, err, tc.field)
			}
		})
	}
	bad := testManifest()
	bad.RootHash = "nope"
	var fieldErr *FieldError
	if _, err := NewConfidentialParams(bad); !errors.As(err, &fieldErr) {
		t.Fatalf("NewConfidentialParams with an invalid manifest = %v, want a FieldError", err)
	}
}

// TestConfidentialParams_OtherModels: only its own word selects the model, and
// the readers of the other models refuse a confidential line as before.
func TestConfidentialParams_OtherModels(t *testing.T) {
	confidential := strings.Join(testConfidentialParams(t).Args(), " ")
	for _, cmdline := range []string{
		"", "root=/dev/sda2 quiet",
		strings.Join(testParams(t).Args(), " "),
		ParamBootModel + "=" + BootModelNBD,
		"x" + confidential,
	} {
		got, ok, err := ConfidentialParamsFromCmdline(cmdline)
		if err != nil || ok || got != (ConfidentialParams{}) {
			t.Fatalf("ConfidentialParamsFromCmdline(%q) = %+v, %v, %v, want not confidential", cmdline, got, ok, err)
		}
	}
	var fieldErr *FieldError
	if _, _, err := ParamsFromCmdline(confidential); !errors.As(err, &fieldErr) || fieldErr.Field != ParamBootModel {
		t.Fatalf("ParamsFromCmdline of a confidential line = %v, want a %s FieldError", err, ParamBootModel)
	}
	if _, err := BootModelFromCmdline(confidential); !errors.As(err, &fieldErr) || fieldErr.Field != ParamBootModel {
		t.Fatalf("BootModelFromCmdline of a confidential line = %v, want a %s FieldError", err, ParamBootModel)
	}
}

// TestConfidentialBootShell: the scripts answer yes for the word in any of the
// files, also beside another model, which platform-initrd then refuses.
func TestConfidentialBootShell(t *testing.T) {
	const word = "platform_boot_model=confidential"
	for name, tc := range map[string]struct {
		cmdlines []string
		want     bool
	}{
		"no file":            {nil, false},
		"disk":               {[]string{"root=/dev/sda2 quiet"}, false},
		"diskless":           {[]string{"platform_boot_model=diskless"}, false},
		"a longer value":     {[]string{word + "x"}, false},
		"a longer key":       {[]string{"x" + word}, false},
		"the first has it":   {[]string{"ro " + word, "ro"}, true},
		"the second has it":  {[]string{"ro", "ro\t" + word}, true},
		"beside another one": {[]string{"platform_boot_model=diskless " + word}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"-c", ConfidentialBootShell + `platformd_boots_confidential "$@"`, "sh", filepath.Join(dir, "missing")}
			for i, cmdline := range tc.cmdlines {
				path := filepath.Join(dir, "cmdline"+string(rune('0'+i)))
				if err := os.WriteFile(path, []byte(cmdline+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				args = append(args, path)
			}
			err := exec.Command("/bin/sh", args...).Run()
			var exitErr *exec.ExitError
			if err != nil && !errors.As(err, &exitErr) {
				t.Fatal(err)
			}
			if got := err == nil; got != tc.want {
				t.Fatalf("platformd_boots_confidential = %v, want %v", got, tc.want)
			}
		})
	}
}
