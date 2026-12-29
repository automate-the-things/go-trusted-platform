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
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uefi/firmware"
)

const (
	// EntryDescription is the name of the boot entry in the firmware's menu.
	EntryDescription = "Trusted Platform (next)"

	varBootNext    = "BootNext"
	varBootOrder   = "BootOrder"
	varBootCurrent = "BootCurrent"
	bootEntryStem  = "Boot"

	// bootVarAttributes are the attributes of BootNext and of a boot entry.
	bootVarAttributes = uefi.AttrNonVolatile | uefi.AttrBootserviceAccess | uefi.AttrRuntimeAccess
)

var (
	// ErrBootNextInUse reports that BootNext already names an entry this
	// package did not make. Arming would lose that request.
	ErrBootNextInUse = errors.New("bootonce: BootNext already names another boot entry")
	// ErrNoFreeEntry reports that every boot entry number is taken.
	ErrNoFreeEntry = errors.New("bootonce: no free boot entry number")

	errNoImage     = errors.New("bootonce: no image path")
	errNoPartition = errors.New("bootonce: no partition")
	errNotTwoBytes = errors.New("bootonce: not a boot entry number")
	errStillThere  = errors.New("bootonce: still set after it was deleted")
)

// VariableError reports a firmware variable that could not be read, written or
// deleted.
type VariableError struct {
	Op    string
	Name  string
	Cause error
}

// Error implements the error interface.
func (e *VariableError) Error() string {
	return "bootonce: " + e.Op + " " + e.Name + ": " + e.Cause.Error()
}

// Unwrap returns the cause.
func (e *VariableError) Unwrap() error { return e.Cause }

// NotKeptError reports a firmware that accepted a variable and did not keep it.
// It matches ErrBootOnceUnsupported.
type NotKeptError struct {
	Name string
}

// Error implements the error interface.
func (e *NotKeptError) Error() string {
	return "bootonce: the firmware did not keep " + e.Name + " as written"
}

// Unwrap returns ErrBootOnceUnsupported.
func (e *NotKeptError) Unwrap() error { return ErrBootOnceUnsupported }

// Variables is the firmware's variable store. A variable that is not set is
// reported with firmware.ErrVariableNotFound.
type Variables interface {
	Read(name string, guid uefi.GUID) (data []byte, attributes uint32, err error)
	Write(name string, guid uefi.GUID, attributes uint32, data []byte) error
	Delete(name string, guid uefi.GUID) error
	List() ([]firmware.VariableInfo, error)
}

// efivarfs is the variable store of the running firmware.
type efivarfs struct{}

func (efivarfs) Read(name string, guid uefi.GUID) ([]byte, uint32, error) {
	return firmware.ReadVariable(name, guid)
}

func (efivarfs) Write(name string, guid uefi.GUID, attributes uint32, data []byte) error {
	return firmware.WriteVariable(name, guid, attributes, data)
}

func (efivarfs) Delete(name string, guid uefi.GUID) error {
	return firmware.DeleteVariable(name, guid)
}

func (efivarfs) List() ([]firmware.VariableInfo, error) { return firmware.ListVariables() }

// UEFIConfig names the staged image to the firmware.
type UEFIConfig struct {
	// Partition is the EFI system partition the image is on.
	Partition uefi.HardDrive
	// Image is the path of the image from the root of that partition.
	Image string
	// Variables is the variable store. Nil means the running firmware's.
	Variables Variables
}

// UEFI starts the staged image through a boot entry that BootOrder does not
// list and BootNext names. The firmware deletes BootNext before it starts the
// entry.
type UEFI struct {
	vars      Variables
	partition uefi.HardDrive
	image     string
	option    []byte
}

var _ Firmware = (*UEFI)(nil)

// NewUEFI returns the UEFI means. A node whose firmware does not say which boot
// entry it started is refused with ErrBootOnceUnsupported.
func NewUEFI(config UEFIConfig) (*UEFI, error) {
	if strings.Trim(config.Image, `/\`) == "" {
		return nil, errNoImage
	}
	if config.Partition.GUID.IsZero() || config.Partition.Number == 0 {
		return nil, errNoPartition
	}
	file := uefi.NewFilePathNode(config.Image)
	option, err := (&uefi.LoadOption{
		Attributes:  uefi.LoadOptionActive,
		Description: EntryDescription,
		FilePaths:   []uefi.DevicePath{{config.Partition.Node(), file}},
	}).Bytes()
	if err != nil {
		return nil, err
	}
	image, _ := file.FilePath()
	u := &UEFI{vars: config.Variables, partition: config.Partition, image: image, option: option}
	if u.vars == nil {
		u.vars = efivarfs{}
	}

	_, set, err := u.number(varBootCurrent)
	if errors.Is(err, firmware.ErrNotAvailable) || (err == nil && !set) {
		return nil, ErrBootOnceUnsupported
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

// Arm writes the boot entry, then BootNext, and reads both back.
func (u *UEFI) Arm() error {
	entries, err := u.entries()
	if err != nil {
		return err
	}
	next, set, err := u.number(varBootNext)
	if err != nil {
		return err
	}
	if set && !entries[next].ours {
		return ErrBootNextInUse
	}
	if err := u.Disarm(); err != nil {
		return err
	}
	number, err := u.freeNumber(entries)
	if err != nil {
		return err
	}
	if err := u.arm(number); err != nil {
		// BootNext was free or ours, and the number was free: both are this
		// call's to remove. BootNext goes first, so it never names nothing.
		return errors.Join(err, u.remove(varBootNext), u.remove(entryName(number)))
	}
	return nil
}

// arm writes the entry and BootNext and checks that the firmware kept them, and
// that it did not put the entry into BootOrder.
func (u *UEFI) arm(number uint16) error {
	if err := u.writeKept(entryName(number), u.option); err != nil {
		return err
	}
	if err := u.writeKept(varBootNext, binary.LittleEndian.AppendUint16(nil, number)); err != nil {
		return err
	}
	order, err := u.bootOrder()
	if err != nil {
		return err
	}
	if slices.Contains(order, number) {
		return &NotKeptError{Name: varBootOrder}
	}
	return nil
}

// Disarm removes BootNext when it names an entry of this package, and every
// such entry.
func (u *UEFI) Disarm() error {
	entries, err := u.entries()
	if err != nil {
		return err
	}
	next, set, err := u.number(varBootNext)
	if err != nil {
		return err
	}
	if set && entries[next].ours {
		if err := u.remove(varBootNext); err != nil {
			return err
		}
	}
	for _, e := range entries {
		if !e.ours {
			continue
		}
		if err := u.remove(e.name); err != nil {
			return err
		}
	}
	return nil
}

// StartedOnce reports whether the firmware started this package's entry.
func (u *UEFI) StartedOnce() (bool, error) {
	current, set, err := u.number(varBootCurrent)
	if err != nil || !set {
		return false, err
	}
	entries, err := u.entries()
	if err != nil {
		return false, err
	}
	return entries[current].ours, nil
}

// entry is one Boot#### variable.
type entry struct {
	name string
	ours bool
}

// entries returns the firmware's boot entries by number.
func (u *UEFI) entries() (map[uint16]entry, error) {
	variables, err := u.vars.List()
	if err != nil {
		return nil, &VariableError{Op: "list", Name: "variables", Cause: err}
	}
	entries := make(map[uint16]entry)
	for _, v := range variables {
		number, ok := entryNumber(v.Name)
		if !ok || !v.GUID.Equal(uefi.EFIGlobalVariable) {
			continue
		}
		data, _, err := u.vars.Read(v.Name, uefi.EFIGlobalVariable)
		if err != nil && !errors.Is(err, firmware.ErrVariableNotFound) && !errors.Is(err, firmware.ErrInvalidData) {
			return nil, &VariableError{Op: "read", Name: v.Name, Cause: err}
		}
		entries[number] = entry{name: v.Name, ours: err == nil && u.isOurs(data)}
	}
	return entries, nil
}

// isOurs reports whether a boot entry is one this package made for the staged
// image: its description, its partition and its file all match. An entry that
// does not decode is somebody else's.
func (u *UEFI) isOurs(data []byte) bool {
	option, err := uefi.ParseLoadOption(data)
	if err != nil || option.Description != EntryDescription || len(option.FilePaths[0]) != 2 {
		return false
	}
	drive, isDrive := option.FilePaths[0][0].HardDrive()
	file, isFile := option.FilePaths[0][1].FilePath()
	return isDrive && isFile && drive.GUID.Equal(u.partition.GUID) && strings.EqualFold(file, u.image)
}

// freeNumber returns the lowest number that no entry, BootOrder or this start
// uses. A number BootOrder lists would put the entry into the boot order, and
// the number of this start would make StartedOnce true before the next one.
func (u *UEFI) freeNumber(entries map[uint16]entry) (uint16, error) {
	order, err := u.bootOrder()
	if err != nil {
		return 0, err
	}
	current, set, err := u.number(varBootCurrent)
	if err != nil {
		return 0, err
	}
	for n := range 1 << 16 {
		number := uint16(n) // #nosec G115 -- bounded by the loop
		_, taken := entries[number]
		if taken || (set && number == current) || slices.Contains(order, number) {
			continue
		}
		return number, nil
	}
	return 0, ErrNoFreeEntry
}

// bootOrder reads BootOrder. A firmware that has none has an empty order.
func (u *UEFI) bootOrder() ([]uint16, error) {
	data, _, err := u.vars.Read(varBootOrder, uefi.EFIGlobalVariable)
	if errors.Is(err, firmware.ErrVariableNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, &VariableError{Op: "read", Name: varBootOrder, Cause: err}
	}
	order := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		order = append(order, binary.LittleEndian.Uint16(data[i:]))
	}
	return order, nil
}

// number reads a variable that holds one boot entry number, and whether it is
// set.
func (u *UEFI) number(name string) (number uint16, set bool, err error) {
	data, _, err := u.vars.Read(name, uefi.EFIGlobalVariable)
	if errors.Is(err, firmware.ErrVariableNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, &VariableError{Op: "read", Name: name, Cause: err}
	}
	if len(data) != 2 {
		return 0, false, &VariableError{Op: "read", Name: name, Cause: errNotTwoBytes}
	}
	return binary.LittleEndian.Uint16(data), true, nil
}

// writeKept writes a variable and reads it back.
func (u *UEFI) writeKept(name string, data []byte) error {
	if err := u.vars.Write(name, uefi.EFIGlobalVariable, bootVarAttributes, data); err != nil {
		return &VariableError{Op: "write", Name: name, Cause: err}
	}
	kept, attributes, err := u.vars.Read(name, uefi.EFIGlobalVariable)
	if errors.Is(err, firmware.ErrVariableNotFound) {
		return &NotKeptError{Name: name}
	}
	if err != nil {
		return &VariableError{Op: "read", Name: name, Cause: err}
	}
	if attributes != bootVarAttributes || !bytes.Equal(kept, data) {
		return &NotKeptError{Name: name}
	}
	return nil
}

// remove deletes a variable and checks that it is gone. One that is not set is
// removed already.
func (u *UEFI) remove(name string) error {
	err := u.vars.Delete(name, uefi.EFIGlobalVariable)
	if errors.Is(err, firmware.ErrVariableNotFound) {
		return nil
	}
	if err != nil {
		return &VariableError{Op: "delete", Name: name, Cause: err}
	}
	if _, _, err := u.vars.Read(name, uefi.EFIGlobalVariable); !errors.Is(err, firmware.ErrVariableNotFound) {
		return &VariableError{Op: "delete", Name: name, Cause: errStillThere}
	}
	return nil
}

// entryName is the variable name of a boot entry.
func entryName(number uint16) string {
	return fmt.Sprintf("%s%04X", bootEntryStem, number)
}

// entryNumber is the number in the name of a boot entry's variable.
func entryNumber(name string) (uint16, bool) {
	digits, ok := strings.CutPrefix(name, bootEntryStem)
	if !ok || len(digits) != 4 {
		return 0, false
	}
	number, err := strconv.ParseUint(digits, 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(number), true // #nosec G115 -- parsed as 16 bits
}
