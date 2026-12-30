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

package computequota

import (
	"reflect"
	"runtime"
	"sync"
	"weak"
)

// Slot lets Install reach an orchestrator's guard. It is a field of the
// orchestrator, which registers it when it is made. The orchestrator has no
// exported method for it, so only this module can set or clear the guard.
type Slot struct {
	install func(guard *Guard)
}

// slots are the registered slots by the address of their orchestrator. They
// keep no orchestrator alive.
var slots sync.Map // uintptr -> weak.Pointer[Slot]

// Register makes Install run install for owner, which has slot as a field.
// install binds the guard to the owner's resources and keeps it.
func Register[T any](owner *T, slot *Slot, install func(guard *Guard)) {
	slot.install = install
	address, kept := reflect.ValueOf(owner).Pointer(), weak.Make(slot)
	slots.Store(address, kept)
	runtime.AddCleanup(owner, func(address uintptr) { slots.CompareAndDelete(address, kept) }, address)
}

// Install makes every create of the orchestrator reserve through guard. It is
// called once, before the orchestrator serves requests, and reports false for
// an orchestrator that registered no slot.
func Install(orchestrator any, guard *Guard) bool {
	owner := reflect.ValueOf(orchestrator)
	if owner.Kind() != reflect.Pointer || owner.IsNil() {
		return false
	}
	kept, ok := slots.Load(owner.Pointer())
	if !ok {
		return false
	}
	slot := kept.(weak.Pointer[Slot]).Value()
	if slot == nil {
		return false
	}
	slot.install(guard)
	runtime.KeepAlive(orchestrator)
	return true
}
