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

package bootonce

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi/firmware"
)

var (
	errTest = errors.New("test: refused")

	testPartition = uefi.HardDrive{
		Number: 1, Start: 2048, Size: 409600,
		GUID: uefi.MustParseGUID("00112233-4455-6677-8899-AABBCCDDEEFF"),
	}
)

const testImage = "EFI/Linux/trusted-platform-next.efi"

type fakeVariable struct {
	attributes uint32
	data       []byte
}

// fakeVariables is a variable store in memory, in the global namespace. The
// hooks stand for a firmware that misbehaves.
type fakeVariables struct {
	vars    map[string]fakeVariable
	onWrite func(name string) error
	onRead  func(name string) error
	afterOK func(name string)
	// onDelete may refuse a delete. kept is a variable whose delete is
	// accepted and does nothing.
	onDelete func(name string) error
	kept     string
	listErr  error
	deletes  int
}

func (f *fakeVariables) Read(name string, _ uefi.GUID) ([]byte, uint32, error) {
	if f.onRead != nil {
		if err := f.onRead(name); err != nil {
			return nil, 0, err
		}
	}
	v, ok := f.vars[name]
	if !ok {
		return nil, 0, firmware.ErrVariableNotFound
	}
	return bytes.Clone(v.data), v.attributes, nil
}

func (f *fakeVariables) Write(name string, _ uefi.GUID, attributes uint32, data []byte) error {
	if f.onWrite != nil {
		if err := f.onWrite(name); err != nil {
			return err
		}
	}
	f.vars[name] = fakeVariable{attributes: attributes, data: bytes.Clone(data)}
	if f.afterOK != nil {
		f.afterOK(name)
	}
	return nil
}

func (f *fakeVariables) Delete(name string, _ uefi.GUID) error {
	if _, ok := f.vars[name]; !ok {
		return firmware.ErrVariableNotFound
	}
	if f.onDelete != nil {
		if err := f.onDelete(name); err != nil {
			return err
		}
	}
	if name == f.kept {
		return nil
	}
	f.deletes++
	delete(f.vars, name)
	return nil
}

func (f *fakeVariables) List() ([]firmware.VariableInfo, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []firmware.VariableInfo
	for _, name := range slices.Sorted(maps.Keys(f.vars)) {
		out = append(out, firmware.VariableInfo{Name: name, GUID: uefi.EFIGlobalVariable})
	}
	return out, nil
}

// start is what the firmware does at a reset: it takes BootNext, deletes it and
// sets BootCurrent, or starts the first entry of BootOrder.
func (f *fakeVariables) start() {
	number := f.vars[varBootOrder].data[:2]
	if next, ok := f.vars[varBootNext]; ok {
		number = next.data
		delete(f.vars, varBootNext)
	}
	f.vars[varBootCurrent] = fakeVariable{attributes: 6, data: bytes.Clone(number)}
}

func bootOption(t *testing.T, description string, drive uefi.HardDrive, file string) []byte {
	t.Helper()
	data, err := (&uefi.LoadOption{
		Attributes: uefi.LoadOptionActive, Description: description,
		FilePaths: []uefi.DevicePath{{drive.Node(), uefi.NewFilePathNode(file)}},
	}).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// newFakeVariables is a firmware that started entry 0001 of the order 0001,
// 0000, 0002, where 0002 is listed and does not exist. The other entries are
// close to this package's own, or do not decode.
func newFakeVariables(t *testing.T) *fakeVariables {
	t.Helper()
	elsewhere := testPartition
	elsewhere.GUID = uefi.MustParseGUID("11111111-4455-6677-8899-AABBCCDDEEFF")
	v := func(data []byte) fakeVariable { return fakeVariable{attributes: bootVarAttributes, data: data} }
	return &fakeVariables{vars: map[string]fakeVariable{
		"Boot0000":     v(bootOption(t, "Trusted Platform", testPartition, "EFI/BOOT/BOOTX64.EFI")),
		"Boot0001":     v(bootOption(t, "Other", testPartition, testImage)),
		"Boot0003":     v(bootOption(t, EntryDescription, elsewhere, testImage)),
		"Boot0004":     v([]byte{1, 2, 3}),
		"Boot0006":     v(bootOption(t, EntryDescription, testPartition, "EFI/Linux/other.efi")),
		"BootOptions":  v([]byte{1}),
		varBootOrder:   v([]byte{1, 0, 0, 0, 2, 0}),
		varBootCurrent: {attributes: 6, data: []byte{1, 0}},
	}}
}

func newTestUEFI(t *testing.T, vars *fakeVariables) *UEFI {
	t.Helper()
	u, err := NewUEFI(UEFIConfig{Partition: testPartition, Image: testImage, Variables: vars})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func wantVariables(t *testing.T, got, want map[string]fakeVariable) {
	t.Helper()
	if !maps.EqualFunc(got, want, func(a, b fakeVariable) bool {
		return a.attributes == b.attributes && bytes.Equal(a.data, b.data)
	}) {
		t.Fatalf("variables are %v, want %v", got, want)
	}
}

func TestUEFI_ArmsBootNextOutsideTheBootOrder(t *testing.T) {
	vars := newFakeVariables(t)
	want := maps.Clone(vars.vars)
	u := newTestUEFI(t, vars)

	// 0002 is free, but BootOrder lists it: the entry has to be 0005.
	want["Boot0005"] = fakeVariable{bootVarAttributes, bootOption(t, EntryDescription, testPartition, testImage)}
	want[varBootNext] = fakeVariable{bootVarAttributes, []byte{5, 0}}
	for range 2 { // arming again replaces the entry and leaves one
		if err := u.Arm(); err != nil {
			t.Fatal(err)
		}
		if entries, err := u.entries(); err != nil || len(entries) != 6 {
			t.Fatalf("entries %v (%v), want one more than the five there were", entries, err)
		}
	}
	delete(vars.vars, varBootNext)
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	if err := u.Disarm(); err != nil {
		t.Fatal(err)
	}
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	wantVariables(t, vars.vars, want)
}

func TestUEFI_ArmFailureLeavesNothing(t *testing.T) {
	drop := func(f *fakeVariables, target string) {
		f.afterOK = func(name string) {
			if name == target {
				delete(f.vars, name)
			}
		}
	}
	alter := func(f *fakeVariables, target string, change func(*fakeVariable)) {
		f.afterOK = func(name string) {
			if name == target {
				v := f.vars[name]
				change(&v)
				f.vars[name] = v
			}
		}
	}
	refuse := func(target string) func(string) error {
		return func(name string) error {
			if name == target {
				return errTest
			}
			return nil
		}
	}
	for name, tc := range map[string]struct {
		fault func(*fakeVariables)
		want  error
	}{
		"entry write refused":    {func(f *fakeVariables) { f.onWrite = refuse("Boot0005") }, errTest},
		"BootNext write refused": {func(f *fakeVariables) { f.onWrite = refuse(varBootNext) }, errTest},
		"entry not kept":         {func(f *fakeVariables) { drop(f, "Boot0005") }, ErrBootOnceUnsupported},
		"BootNext not kept":      {func(f *fakeVariables) { drop(f, varBootNext) }, ErrBootOnceUnsupported},
		"entry changed": {func(f *fakeVariables) {
			alter(f, "Boot0005", func(v *fakeVariable) { v.data = v.data[:8] })
		}, ErrBootOnceUnsupported},
		"BootNext changed": {func(f *fakeVariables) {
			alter(f, varBootNext, func(v *fakeVariable) { v.data = []byte{1, 0} })
		}, ErrBootOnceUnsupported},
		"BootNext not kept over a reset": {func(f *fakeVariables) {
			alter(f, varBootNext, func(v *fakeVariable) { v.attributes &^= uefi.AttrNonVolatile })
		}, ErrBootOnceUnsupported},
	} {
		t.Run(name, func(t *testing.T) {
			vars := newFakeVariables(t)
			want := maps.Clone(vars.vars)
			tc.fault(vars)
			if err := newTestUEFI(t, vars).Arm(); !errors.Is(err, tc.want) {
				t.Fatalf("Arm returned %v, want %v", err, tc.want)
			}
			wantVariables(t, vars.vars, want)
		})
	}

	t.Run("the firmware lists the entry in BootOrder", func(t *testing.T) {
		vars := newFakeVariables(t)
		listed := fakeVariable{bootVarAttributes, []byte{1, 0, 0, 0, 2, 0, 5, 0}}
		vars.afterOK = func(name string) {
			if name == "Boot0005" {
				vars.vars[varBootOrder] = listed
			}
		}
		want := maps.Clone(vars.vars)
		want[varBootOrder] = listed // the firmware's change, not undone here
		if err := newTestUEFI(t, vars).Arm(); !errors.Is(err, ErrBootOnceUnsupported) {
			t.Fatalf("Arm returned %v, want ErrBootOnceUnsupported", err)
		}
		wantVariables(t, vars.vars, want)
	})

	t.Run("BootNext of somebody else", func(t *testing.T) {
		vars := newFakeVariables(t)
		vars.vars[varBootNext] = fakeVariable{bootVarAttributes, []byte{0, 0}}
		want := maps.Clone(vars.vars)
		if err := newTestUEFI(t, vars).Arm(); !errors.Is(err, ErrBootNextInUse) {
			t.Fatalf("Arm returned %v, want ErrBootNextInUse", err)
		}
		wantVariables(t, vars.vars, want)
	})
}

func TestUEFI_DisarmRemovesTheEntry(t *testing.T) {
	vars := newFakeVariables(t)
	want := maps.Clone(vars.vars)
	u := newTestUEFI(t, vars)
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := u.Disarm(); err != nil {
			t.Fatal(err)
		}
		wantVariables(t, vars.vars, want)
	}
	if vars.deletes != 2 {
		t.Fatalf("%d variables deleted, want the entry and BootNext once each", vars.deletes)
	}

	// BootNext that names another entry stays.
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	vars.vars[varBootNext] = fakeVariable{bootVarAttributes, []byte{0, 0}}
	want[varBootNext] = vars.vars[varBootNext]
	if err := u.Disarm(); err != nil {
		t.Fatal(err)
	}
	wantVariables(t, vars.vars, want)

	// An entry that cannot be read may be this package's: that is an error, not
	// a success.
	vars.onRead = func(name string) error {
		if name == "Boot0003" {
			return firmware.ErrPermissionDenied
		}
		return nil
	}
	if err := u.Disarm(); !errors.Is(err, firmware.ErrPermissionDenied) {
		t.Fatalf("Disarm returned %v, want ErrPermissionDenied", err)
	}
}

func TestUEFI_StartedOnce(t *testing.T) {
	vars := newFakeVariables(t)
	u := newTestUEFI(t, vars)
	check := func(when string, want bool) {
		t.Helper()
		if got, err := u.StartedOnce(); err != nil || got != want {
			t.Fatalf("%s: StartedOnce is %v (%v), want %v", when, got, err, want)
		}
	}
	check("before arming", false)
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	check("armed, not started", false)
	vars.start()
	check("the armed start", true)
	vars.start()
	check("the start after it", false)

	// Armed again from the staged image's own start: the new entry must not
	// take the number of this start.
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	vars.start()
	check("the second armed start", true)
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	check("armed during the armed start", false)
	if err := u.Disarm(); err != nil {
		t.Fatal(err)
	}
	check("disarmed", false)

	// The number of this start is free after Disarm. The next entry must not
	// take it.
	vars = newFakeVariables(t)
	u = newTestUEFI(t, vars)
	if err := u.Arm(); err != nil {
		t.Fatal(err)
	}
	vars.start()
	check("the armed start of a second node", true)
	if err := errors.Join(u.Disarm(), u.Arm()); err != nil {
		t.Fatal(err)
	}
	check("disarmed and armed during the armed start", false)
}

func TestSelect_NoMeansIsRefused(t *testing.T) {
	config := UEFIConfig{Partition: testPartition, Image: testImage}
	uefiMeans := func(vars *fakeVariables) Means {
		return func() (Firmware, error) {
			c := config
			c.Variables = vars
			return NewUEFI(c)
		}
	}
	none := &fakeVariables{onRead: func(string) error { return firmware.ErrNotAvailable }}
	silent := &fakeVariables{} // variables, and none that says what was started
	broken := &fakeVariables{onRead: func(string) error { return errTest }}

	for name, means := range map[string][]Means{
		"no mechanism is known":   nil,
		"no variables":            {uefiMeans(none)},
		"the start is not stated": {uefiMeans(silent)},
		"neither of two":          {uefiMeans(none), uefiMeans(silent)},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Select(means...); got != nil || !errors.Is(err, ErrBootOnceUnsupported) {
				t.Fatalf("Select returned %v, %v, want ErrBootOnceUnsupported", got, err)
			}
		})
	}

	t.Run("the first one the node has", func(t *testing.T) {
		if got, err := Select(uefiMeans(none), uefiMeans(newFakeVariables(t))); got == nil || err != nil {
			t.Fatalf("Select returned %v, %v", got, err)
		}
	})
	t.Run("a mechanism that cannot be told ends the search", func(t *testing.T) {
		got, err := Select(uefiMeans(broken), uefiMeans(newFakeVariables(t)))
		if got != nil || !errors.Is(err, errTest) || errors.Is(err, ErrBootOnceUnsupported) {
			t.Fatalf("Select returned %v, %v, want the cause", got, err)
		}
	})
}

// TestUEFI_FirmwareFaultIsAnError drives each fault of the variable store on a
// node that is armed. None may pass for a success, and none may touch an entry
// of somebody else.
func TestUEFI_FirmwareFaultIsAnError(t *testing.T) {
	arm := (*UEFI).Arm
	disarm := (*UEFI).Disarm
	started := func(u *UEFI) error {
		yes, err := u.StartedOnce()
		if yes {
			return errors.New("test: StartedOnce is true")
		}
		return err
	}
	refuse := func(target string) func(string) error {
		return func(name string) error {
			if name == target {
				return errTest
			}
			return nil
		}
	}
	set := func(name string, data ...byte) func(*fakeVariables) {
		return func(f *fakeVariables) { f.vars[name] = fakeVariable{bootVarAttributes, data} }
	}
	unreadable := func(name string) func(*fakeVariables) {
		return func(f *fakeVariables) { f.onRead = refuse(name) }
	}
	unlisted := func(f *fakeVariables) { f.listErr = errTest }

	for name, tc := range map[string]struct {
		fault    func(*fakeVariables)
		call     func(*UEFI) error
		want     error
		variable string
	}{
		"Arm, no listing":                  {unlisted, arm, errTest, "variables"},
		"Arm, BootNext unreadable":         {unreadable(varBootNext), arm, errTest, varBootNext},
		"Arm, BootNext malformed":          {set(varBootNext, 5), arm, errNotTwoBytes, varBootNext},
		"Arm, BootOrder unreadable":        {unreadable(varBootOrder), arm, errTest, varBootOrder},
		"Arm, BootCurrent unreadable":      {unreadable(varBootCurrent), arm, errTest, varBootCurrent},
		"Arm, old entry stays":             {func(f *fakeVariables) { f.kept = "Boot0005" }, arm, errStillThere, "Boot0005"},
		"Disarm, no listing":               {unlisted, disarm, errTest, "variables"},
		"Disarm, BootNext unreadable":      {unreadable(varBootNext), disarm, errTest, varBootNext},
		"Disarm, BootNext malformed":       {set(varBootNext, 5, 0, 0), disarm, errNotTwoBytes, varBootNext},
		"Disarm, BootNext refused":         {func(f *fakeVariables) { f.onDelete = refuse(varBootNext) }, disarm, errTest, varBootNext},
		"Disarm, BootNext stays":           {func(f *fakeVariables) { f.kept = varBootNext }, disarm, errStillThere, varBootNext},
		"Disarm, entry refused":            {func(f *fakeVariables) { f.onDelete = refuse("Boot0005") }, disarm, errTest, "Boot0005"},
		"Disarm, entry stays":              {func(f *fakeVariables) { f.kept = "Boot0005" }, disarm, errStillThere, "Boot0005"},
		"StartedOnce, no listing":          {unlisted, started, errTest, "variables"},
		"StartedOnce, start unreadable":    {unreadable(varBootCurrent), started, errTest, varBootCurrent},
		"StartedOnce, start malformed":     {set(varBootCurrent), started, errNotTwoBytes, varBootCurrent},
		"StartedOnce, an entry unreadable": {unreadable("Boot0005"), started, errTest, "Boot0005"},
	} {
		t.Run(name, func(t *testing.T) {
			vars := newFakeVariables(t)
			others := maps.Clone(vars.vars)
			u := newTestUEFI(t, vars)
			if err := u.Arm(); err != nil {
				t.Fatal(err)
			}
			tc.fault(vars)
			err := tc.call(u)
			var typed *VariableError
			if !errors.Is(err, tc.want) || !errors.As(err, &typed) || typed.Name != tc.variable {
				t.Fatalf("returned %v, want %v about %s", err, tc.want, tc.variable)
			}
			for name, want := range others {
				if name == varBootCurrent {
					continue // two cases replace it
				}
				if got := vars.vars[name]; !bytes.Equal(got.data, want.data) {
					t.Fatalf("%s is %v, want %v", name, got.data, want.data)
				}
			}
		})
	}
}

// A failed Arm that cannot be undone reports both faults.
func TestUEFI_ArmReportsAFailedUndo(t *testing.T) {
	vars := newFakeVariables(t)
	u := newTestUEFI(t, vars)
	vars.onWrite = func(name string) error {
		if name == varBootNext {
			return errTest
		}
		return nil
	}
	vars.kept = "Boot0005"
	if err := u.Arm(); !errors.Is(err, errTest) || !errors.Is(err, errStillThere) {
		t.Fatalf("Arm returned %v, want the refused write and the entry that stayed", err)
	}

	// A read back that fails is a fault, and what was written goes again.
	vars = newFakeVariables(t)
	want := maps.Clone(vars.vars)
	u = newTestUEFI(t, vars)
	vars.afterOK = func(written string) {
		vars.onRead = func(name string) error {
			if _, there := vars.vars[name]; there && name == written {
				return errTest
			}
			return nil
		}
	}
	if err := u.Arm(); !errors.Is(err, errTest) {
		t.Fatalf("Arm returned %v, want the failed read back", err)
	}
	wantVariables(t, vars.vars, want)
}

func TestUEFI_BootOrderMissingOrLost(t *testing.T) {
	t.Run("a firmware without one is armed and gets none", func(t *testing.T) {
		vars := newFakeVariables(t)
		delete(vars.vars, varBootOrder)
		if err := newTestUEFI(t, vars).Arm(); err != nil {
			t.Fatal(err)
		}
		if _, there := vars.vars[varBootOrder]; there {
			t.Fatal("Arm made a BootOrder")
		}
		if got := vars.vars[varBootNext].data; !bytes.Equal(got, []byte{2, 0}) {
			t.Fatalf("BootNext is %v, want the free entry 0002", got)
		}
	})
	t.Run("one that cannot be checked is not armed", func(t *testing.T) {
		vars := newFakeVariables(t)
		want := maps.Clone(vars.vars)
		vars.afterOK = func(string) {
			vars.onRead = func(name string) error {
				if name == varBootOrder {
					return errTest
				}
				return nil
			}
		}
		if err := newTestUEFI(t, vars).Arm(); !errors.Is(err, errTest) {
			t.Fatalf("Arm returned %v, want the failed read", err)
		}
		wantVariables(t, vars.vars, want)
	})
}

func TestUEFI_NoFreeEntry(t *testing.T) {
	vars := newFakeVariables(t)
	entries := make(map[uint16]entry)
	for n := range 1 << 16 {
		entries[uint16(n)] = entry{name: entryName(uint16(n))}
	}
	// 0001 and 0002 have no entry, but one is this start's and BootOrder lists
	// the other.
	delete(entries, 1)
	delete(entries, 2)
	u := newTestUEFI(t, vars)
	if number, err := u.freeNumber(entries); !errors.Is(err, ErrNoFreeEntry) {
		t.Fatalf("freeNumber returned %d, %v, want ErrNoFreeEntry", number, err)
	}
	delete(entries, 0xFFFF)
	if number, err := u.freeNumber(entries); err != nil || number != 0xFFFF {
		t.Fatalf("freeNumber returned %d, %v, want the last one", number, err)
	}
}

func TestNewUEFI_RefusesAnIncompleteConfig(t *testing.T) {
	for name, config := range map[string]UEFIConfig{
		"no image":     {Partition: testPartition, Image: "/"},
		"no partition": {Image: testImage},
		"no partition number": {
			Partition: uefi.HardDrive{GUID: testPartition.GUID}, Image: testImage,
		},
		"image path too long": {Partition: testPartition, Image: strings.Repeat("a", 1<<15)},
	} {
		t.Run(name, func(t *testing.T) {
			config.Variables = newFakeVariables(t)
			if u, err := NewUEFI(config); u != nil || err == nil {
				t.Fatalf("NewUEFI returned %v, %v, want an error", u, err)
			}
		})
	}
}
