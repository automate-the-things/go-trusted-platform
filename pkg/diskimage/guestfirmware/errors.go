package guestfirmware

// UnpinnedSourceError refuses a firmware source that is not named by a full
// commit and the SHA-256 of its archive.
type UnpinnedSourceError struct {
	// Source is the name of the source (edk2, openssl, brotli).
	Source string
	Reason string
}

func (e *UnpinnedSourceError) Error() string {
	return "guestfirmware: source " + e.Source + " is not pinned: " + e.Reason
}

// ManifestError reports an unreadable or inconsistent manifest.json.
type ManifestError struct {
	Path string
	Err  error
}

func (e *ManifestError) Error() string {
	return "guestfirmware: manifest " + e.Path + ": " + e.Err.Error()
}
func (e *ManifestError) Unwrap() error { return e.Err }

// InputError reports a builder input that cannot be hashed into the cache key.
type InputError struct {
	Path string
	Err  error
}

func (e *InputError) Error() string { return "guestfirmware: input " + e.Path + ": " + e.Err.Error() }
func (e *InputError) Unwrap() error { return e.Err }

// BuildError reports a failed step of Build.
type BuildError struct {
	Step string
	Err  error
}

func (e *BuildError) Error() string { return "guestfirmware: " + e.Step + ": " + e.Err.Error() }
func (e *BuildError) Unwrap() error { return e.Err }

// ReadError reports a firmware file that cannot be read.
type ReadError struct {
	Path string
	Err  error
}

func (e *ReadError) Error() string { return "guestfirmware: reading " + e.Path + ": " + e.Err.Error() }
func (e *ReadError) Unwrap() error { return e.Err }

// FormatError refuses a file that is not a guest firmware this package can
// write keys into.
type FormatError struct{ Reason string }

func (e *FormatError) Error() string { return "guestfirmware: not a guest firmware: " + e.Reason }

// NoHashPageError refuses a firmware that names no page for the hashes of the
// kernel, the initrd and the command line. It would start whatever image the
// host passes.
type NoHashPageError struct{}

func (e *NoHashPageError) Error() string {
	return "guestfirmware: the firmware names no page for the image hashes"
}

// MissingKeyError refuses a set of Secure Boot keys with one left out.
type MissingKeyError struct {
	// Key is PK, KEK or db.
	Key string
}

func (e *MissingKeyError) Error() string {
	return "guestfirmware: no " + e.Key + " certificate"
}

// StoreError reports a variable store the keys could not be written into.
type StoreError struct{ Err error }

func (e *StoreError) Error() string { return "guestfirmware: variable store: " + e.Err.Error() }
func (e *StoreError) Unwrap() error { return e.Err }
