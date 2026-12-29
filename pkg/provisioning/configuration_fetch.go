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

package provisioning

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	// MaxConfigurationResponse bounds the device configuration response a
	// client reads, in bytes.
	MaxConfigurationResponse = 1 << 20

	maxConfigurationRedirects = 10
)

// GetConfiguration requests ConfigurationPath from serverURL with client,
// which presents the device's IDevID, and returns the status and the body.
// The caller owns the body, which carries the device's secrets.
//
// serverURL must be https, and a redirect is followed only within its origin:
// anything else is ErrConfigurationOrigin, so no answer is taken from a peer
// the TLS configuration of client did not authenticate as the control plane. A
// delivered configuration above MaxConfigurationResponse is
// ErrInvalidResponse. The status alone tells a refusal: its body is what
// arrived of it, cut at the same limit.
func GetConfiguration(ctx context.Context, client *http.Client, serverURL string) (int, []byte, error) {
	origin, err := url.Parse(serverURL)
	if err != nil {
		return 0, nil, &SentinelCauseError{Sentinel: ErrConfigurationFetchFailed, Cause: err}
	}
	if origin.Scheme != "https" || origin.Hostname() == "" {
		return 0, nil, &SentinelCauseError{Sentinel: ErrConfigurationOrigin,
			Cause: &MessageError{Msg: fmt.Sprintf("server %q is not an https URL", origin.Redacted())}}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(serverURL, "/")+ConfigurationPath, nil)
	if err != nil {
		return 0, nil, &SentinelCauseError{Sentinel: ErrConfigurationFetchFailed, Cause: err}
	}
	req.Header.Set("Accept", "application/json")

	pinned := *client
	pinned.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if !sameHTTPSOrigin(origin, next.URL) {
			return &SentinelCauseError{Sentinel: ErrConfigurationOrigin,
				Cause: &MessageError{Msg: "the server redirects to another origin"}}
		}
		if len(via) >= maxConfigurationRedirects {
			return &MessageError{Msg: "too many redirects"}
		}
		return nil
	}
	resp, err := pinned.Do(req)
	if err != nil {
		return 0, nil, &SentinelCauseError{Sentinel: ErrConnectionFailed, Cause: err}
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxConfigurationResponse+1))
	if err != nil && resp.StatusCode == http.StatusOK {
		clear(body)
		return 0, nil, &SentinelCauseError{Sentinel: ErrConnectionFailed, Cause: err}
	}
	if len(body) > MaxConfigurationResponse {
		if resp.StatusCode == http.StatusOK {
			clear(body)
			return 0, nil, &SentinelCauseError{Sentinel: ErrInvalidResponse,
				Cause: &MessageError{Msg: fmt.Sprintf("the configuration response is larger than %d bytes", MaxConfigurationResponse)}}
		}
		body = body[:MaxConfigurationResponse]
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
