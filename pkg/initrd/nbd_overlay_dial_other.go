//go:build nbd && !linux

package initrd

import "errors"

// nbdBindToDevice refuses off Linux: without SO_BINDTODEVICE the NBD socket
// cannot be pinned to the overlay interface, so the step never dials.
var nbdBindToDevice = func(uintptr, string) error {
	return errors.New("binding a socket to an interface needs Linux SO_BINDTODEVICE")
}
