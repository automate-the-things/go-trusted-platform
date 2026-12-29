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

// Package configfetch requests a device's platform configuration from the
// control plane. The provisioning client and the initrd share it, so both
// hold the server to the same origin and the same limits.
package configfetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	// Path is the route an enrolled device fetches its platform
	// configuration from.
	Path = "/api/v1/device/configuration"

	// MaxResponse bounds the response body Get reads, in bytes.
	MaxResponse = 1 << 20

	maxRedirects = 10

	// refusalTextWait bounds how long a refusal waits for its text.
	refusalTextWait = time.Second
)

var (
	// ErrRequest reports a request that cannot be made.
	ErrRequest = errors.New("the configuration request cannot be made")

	// ErrOrigin reports a configuration that would come from anywhere but
	// the configured https origin.
	ErrOrigin = errors.New("device configuration is fetched only from the configured https origin")

	// ErrConnection reports a server that gave no complete answer.
	ErrConnection = errors.New("the configuration server gave no complete answer")

	// ErrTooLarge reports a configuration above MaxResponse.
	ErrTooLarge = errors.New("the configuration response is larger than 1 MiB")

	errRedirectOrigin   = errors.New("the server redirects to another origin")
	errTooManyRedirects = errors.New("too many redirects")
)

// Error is a failed fetch: Kind is one of the errors of this package.
type Error struct {
	Kind  error
	Cause error
}

// Error implements the error interface.
func (e *Error) Error() string {
	return e.Kind.Error() + ": " + e.Cause.Error()
}

// Unwrap returns the kind and the cause for errors.Is and errors.As.
func (e *Error) Unwrap() []error {
	return []error{e.Kind, e.Cause}
}

// notHTTPSError names a server URL that is not https.
type notHTTPSError struct{ server string }

func (e *notHTTPSError) Error() string {
	return fmt.Sprintf("server %q is not an https URL", e.server)
}

// Get requests Path from serverURL with client, which presents the device's
// IDevID, and returns the status and the body. The caller owns the body,
// which carries the device's secrets.
//
// serverURL must be https, and a redirect is followed only within its origin:
// anything else is ErrOrigin, so no answer is taken from a peer the TLS
// configuration of client did not authenticate as the control plane. A
// delivered configuration above MaxResponse is ErrTooLarge, and one that is
// cut off is ErrConnection. The status alone decides a refusal, as
// soon as it is there: its body is an optional text, what arrived of it within
// refusalTextWait, cut at the same limit.
func Get(ctx context.Context, client *http.Client, serverURL string) (int, []byte, error) {
	origin, err := url.Parse(serverURL)
	if err != nil {
		return 0, nil, &Error{Kind: ErrRequest, Cause: err}
	}
	if origin.Scheme != "https" || origin.Hostname() == "" {
		return 0, nil, &Error{Kind: ErrOrigin, Cause: &notHTTPSError{server: origin.Redacted()}}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(serverURL, "/")+Path, nil)
	if err != nil {
		return 0, nil, &Error{Kind: ErrRequest, Cause: err}
	}
	req.Header.Set("Accept", "application/json")

	pinned := *client
	pinned.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if !sameHTTPSOrigin(origin, next.URL) {
			return &Error{Kind: ErrOrigin, Cause: errRedirectOrigin}
		}
		if len(via) >= maxRedirects {
			return errTooManyRedirects
		}
		return nil
	}
	resp, err := pinned.Do(req)
	if err != nil {
		return 0, nil, &Error{Kind: ErrConnection, Cause: err}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		// The answer is known: the text gets a moment to arrive, and then
		// the canceled request ends the read.
		defer time.AfterFunc(refusalTextWait, cancel).Stop()
		text, _ := io.ReadAll(io.LimitReader(resp.Body, MaxResponse))
		return resp.StatusCode, text, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil {
		clear(body)
		return 0, nil, &Error{Kind: ErrConnection, Cause: err}
	}
	if len(body) > MaxResponse {
		clear(body)
		return 0, nil, ErrTooLarge
	}
	return resp.StatusCode, body, nil
}

// sameHTTPSOrigin reports whether both URLs are https on the same host and
// port. Hosts are compared in the ASCII form the HTTP client connects to, so
// two names that only fold to each other are two hosts.
func sameHTTPSOrigin(a, b *url.URL) bool {
	if a.Scheme != "https" || b.Scheme != "https" {
		return false
	}
	hostA, okA := asciiHost(a)
	hostB, okB := asciiHost(b)
	return okA && okB && hostA == hostB && httpsPort(a) == httpsPort(b)
}

// asciiHost returns the lower-case ASCII form of the host of u, and false for
// a host that has none. As in net/http, a host that is ASCII already is not
// checked against the IDNA rules: an IPv6 address or a name with an
// underscore is a host the client connects to.
func asciiHost(u *url.URL) (string, bool) {
	host := u.Hostname()
	for i := range len(host) {
		if host[i] >= utf8.RuneSelf {
			ascii, err := idna.Lookup.ToASCII(host)
			return ascii, err == nil && ascii != ""
		}
	}
	return strings.ToLower(host), host != ""
}

// httpsPort returns the port an https URL connects to.
func httpsPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	return "443"
}
