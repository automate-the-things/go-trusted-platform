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

package compute

import (
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestNewDeleteCommand(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newDeleteCommand(getFlags)

	if cmd == nil {
		t.Fatal("newDeleteCommand returned nil")
	}

	if cmd.Use != "delete <vm-id>" {
		t.Errorf("expected Use to be 'delete <vm-id>', got %q", cmd.Use)
	}

	if cmd.Short != "Delete a virtual machine" {
		t.Errorf("unexpected Short description: %q", cmd.Short)
	}

	// Verify aliases
	expectedAliases := []string{"rm", "remove"}
	if len(cmd.Aliases) != len(expectedAliases) {
		t.Fatalf("expected %d aliases, got %d", len(expectedAliases), len(cmd.Aliases))
	}
	for i, alias := range expectedAliases {
		if cmd.Aliases[i] != alias {
			t.Errorf("expected alias[%d] to be %q, got %q", i, alias, cmd.Aliases[i])
		}
	}
}

func TestNewDeleteCommand_RequiresOneArg(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newDeleteCommand(getFlags)

	tests := []struct {
		name      string
		args      []string
		expectErr bool
	}{
		{name: "zero_args", args: []string{}, expectErr: true},
		{name: "one_arg", args: []string{"my-vm"}, expectErr: false},
		{name: "two_args", args: []string{"my-vm", "extra"}, expectErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cmd.Args(cmd, tt.args)
			if tt.expectErr && err == nil {
				t.Error("expected error for invalid args count")
			}
			if !tt.expectErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestNewDeleteCommand_Flags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	cmd := newDeleteCommand(getFlags)

	// force flag with shorthand
	forceFlag := cmd.Flags().Lookup("force")
	if forceFlag == nil {
		t.Fatal("force flag not found")
	}
	if forceFlag.Shorthand != "f" {
		t.Errorf("force flag shorthand: expected 'f', got %q", forceFlag.Shorthand)
	}
	if forceFlag.DefValue != "false" {
		t.Errorf("force flag default: expected 'false', got %q", forceFlag.DefValue)
	}

	// delete-disks flag
	deleteDisksFlag := cmd.Flags().Lookup("delete-disks")
	if deleteDisksFlag == nil {
		t.Fatal("delete-disks flag not found")
	}
	if deleteDisksFlag.DefValue != "false" {
		t.Errorf("delete-disks flag default: expected 'false', got %q", deleteDisksFlag.DefValue)
	}
}

func TestRunDelete_EmptyVMID(t *testing.T) {
	flags := &cli.CommonFlags{
		OutputFormat: cli.OutputFormatTable,
	}

	opts := &deleteOptions{}

	err := runDelete(flags, "", opts)
	if err == nil {
		t.Fatal("expected error for empty VM ID")
	}

	if _, ok := err.(ErrInvalidVMConfig); !ok {
		t.Errorf("expected ErrInvalidVMConfig, got %T: %v", err, err)
	}
}

func TestRunDelete_Embedded(t *testing.T) {
	statuses := map[string]*platformv1.Status{
		"success": {Success: true},
		"refused": {Success: false, Message: "in use"},
		"none":    nil,
	}
	for name, st := range statuses {
		for _, format := range allFormats {
			t.Run(name+"/"+string(format), func(t *testing.T) {
				srv := &fakeComputeServer{deleteStatus: st}
				flags, _ := embeddedFlags(srv, format)
				err := runDelete(flags, "vm-3", &deleteOptions{deleteDisks: true})
				if name == "refused" {
					assertOperationFailed(t, err, "delete")
				} else if err != nil {
					t.Fatalf("runDelete: %v", err)
				}
				if srv.deleteReq.GetId() != "vm-3" || !srv.deleteReq.GetDeleteDisks() {
					t.Errorf("server got %+v, want id vm-3 with disks deleted", srv.deleteReq)
				}
			})
		}
	}
}

func TestRunDelete_Embedded_Errors(t *testing.T) {
	flags, _ := embeddedFlags(&fakeComputeServer{fail: true}, cli.OutputFormatJSON)
	assertOperationFailed(t, runDelete(flags, "vm-3", &deleteOptions{}), "delete")

	flags, _ = embeddedFlags(&fakeComputeServer{deleteStatus: &platformv1.Status{Success: true}}, cli.OutputFormat("xml"))
	assertInvalidOutputFormat(t, runDelete(flags, "vm-3", &deleteOptions{}))
}

// TestDeleteCommand_HelpStatesWhatDeleteRemoves: no host reads --force or
// --delete-disks, so the help names what delete removes on each host and says
// that the two flags change none of it.
func TestDeleteCommand_HelpStatesWhatDeleteRemoves(t *testing.T) {
	cmd := newDeleteCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	help := strings.Join(strings.Fields(cmd.Long), " ")

	for _, want := range []string{
		"A running VM is stopped first",
		"QEMU: the directory of the VM with its boot disk and serial log is removed. Disk images outside that directory are kept.",
		"Containers: the container and its files are removed. Mounted volumes are kept.",
		"AWS: the volumes marked to be deleted with the instance are removed. The others are kept.",
		"GCP: the disks marked to be deleted with the instance are removed. The others are kept.",
		"Azure: the disks whose delete option is Delete are removed. Those with Detach are kept.",
		"--force and --delete-disks are accepted and change nothing",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("the help does not say %q:\n%s", want, cmd.Long)
		}
	}
	for _, wrong := range []string{"only stopped VMs", "preserved unless", "myvm --force", "myvm --delete-disks"} {
		if strings.Contains(help, wrong) {
			t.Errorf("the help says %q, which no host does", wrong)
		}
	}
	for _, name := range []string{"force", "delete-disks"} {
		if usage := cmd.Flags().Lookup(name).Usage; !strings.Contains(usage, "no effect") {
			t.Errorf("the usage of --%s is %q, want it to say that the flag has no effect", name, usage)
		}
	}
}
