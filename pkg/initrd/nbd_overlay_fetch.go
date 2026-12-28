package initrd

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
)

const (
	// DefaultDeviceConfigTimeout bounds one device configuration fetch.
	DefaultDeviceConfigTimeout = 30 * time.Second

	maxDeviceConfigResponse = 1 << 20
)

// HTTPDeviceConfigFetcher is the DeviceConfigFetcher the initrd uses: it
// asks the control plane for the node's platform configuration over mTLS
// (provisioning.ConfigurationPath), presenting the IDevID enroll-01 issued
// (with Key, its private key) as the client certificate and verifying the
// server against RootCAs only. The server finds the device by that
// certificate, so the request carries no identifier and no binding
// credential.
type HTTPDeviceConfigFetcher struct {
	// BaseURL is the control plane, https://host[:port].
	BaseURL string
	// Key is the IDevID's private key; its public key must be the IDevID's.
	Key crypto.Signer
	// RootCAs verifies the server; required, there is no insecure mode.
	RootCAs *x509.CertPool

	// Timeout bounds the fetch; DefaultDeviceConfigTimeout when zero.
	Timeout time.Duration
}

// FetchDeviceConfig fetches the configuration document with idevid as the
// mTLS client certificate and returns its config object.
func (f *HTTPDeviceConfigFetcher) FetchDeviceConfig(ctx context.Context, idevid *x509.Certificate) ([]byte, error) {
	client, base, err := f.client(idevid)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = DefaultDeviceConfigTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+provisioning.ConfigurationPath, nil)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxDeviceConfigResponse))
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("config: %w", err)
	}
	config, err := decodeDeviceConfigResponse(res.StatusCode, raw)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return config, nil
}

// client builds the mTLS client after checking every input, so nothing
// is sent unless the session can present the IDevID and verify the server.
func (f *HTTPDeviceConfigFetcher) client(idevid *x509.Certificate) (*http.Client, string, error) {
	if idevid == nil {
		return nil, "", &MessageError{Msg: "no IDevID to present"}
	}
	if f.Key == nil {
		return nil, "", &MessageError{Msg: "no IDevID private key is configured"}
	}
	pub, ok := f.Key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(idevid.PublicKey) {
		return nil, "", &MessageError{Msg: "the configured key does not match the IDevID"}
	}
	if f.BaseURL == "" {
		return nil, "", &MessageError{Msg: "no configuration server is configured"}
	}
	u, err := url.Parse(f.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, "", &MessageError{Msg: fmt.Sprintf("configuration server %q is not an https URL", f.BaseURL)}
	}
	if f.RootCAs == nil {
		return nil, "", &MessageError{Msg: "no trust roots for the configuration server"}
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    f.RootCAs,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{idevid.Raw},
			PrivateKey:  f.Key,
			Leaf:        idevid,
		}},
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true}}
	return client, strings.TrimRight(f.BaseURL, "/"), nil
}

// decodeDeviceConfigResponse decodes one device-configuration response and
// returns its config object. The response carries the overlay private key in
// base64, so raw is zeroed before it returns, whether or not the response
// decodes; the returned configuration is its own copy.
func decodeDeviceConfigResponse(status int, raw []byte) ([]byte, error) {
	defer clear(raw)
	if status != http.StatusOK {
		msg := http.StatusText(status)
		var refusal struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(raw, &refusal); err == nil && refusal.Error != "" {
			msg = refusal.Error
		}
		return nil, &MessageError{Msg: fmt.Sprintf("HTTP %d: %s", status, msg)}
	}
	var delivered provisioning.ConfigurationResponse
	if err := json.Unmarshal(raw, &delivered); err != nil {
		clear(delivered.Config)
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if len(delivered.Config) == 0 || string(delivered.Config) == "null" {
		return nil, &MessageError{Msg: "the server delivered no configuration"}
	}
	return delivered.Config, nil
}
