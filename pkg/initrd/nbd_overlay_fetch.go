package initrd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// Routes registerProvisioningDeviceRoutes serves (pkg/webservice/v1/router).
	deviceConfigNoncePath = "/api/v1/provisioning/config/nonce"
	deviceConfigPath      = "/api/v1/provisioning/config"

	// DefaultDeviceConfigTimeout bounds one device configuration fetch.
	DefaultDeviceConfigTimeout = 30 * time.Second

	maxDeviceConfigResponse = 1 << 20
)

// HTTPDeviceConfigFetcher is the DeviceConfigFetcher the initrd uses: it
// asks configdelivery for the node's signed device configuration over mTLS,
// presenting the IDevID enroll-01 issued (with Key, its private key) as the
// client certificate and verifying the server against RootCAs only. It
// takes a nonce, then posts the config request.
//
// The request and response types are mirrored from
// configdelivery.ConfigRequest, NonceResponse, ConfigResponse and
// PendingResponse: that package reaches this one through pkg/vtpm, so it
// cannot be imported here.
type HTTPDeviceConfigFetcher struct {
	// BaseURL is the control plane, https://host[:port].
	BaseURL string
	// Key is the IDevID's private key; its public key must be the IDevID's.
	Key crypto.Signer
	// RootCAs verifies the server; required, there is no insecure mode.
	RootCAs *x509.CertPool

	MACAddress string
	EKSerial   string
	// EKCert is the node's TPM Endorsement Key certificate. The server
	// releases a configuration bound to an EK only to the node presenting
	// that EK's certificate.
	EKCert   *x509.Certificate
	EABKeyID string
	EABHMAC  string

	// Timeout bounds the fetch; DefaultDeviceConfigTimeout when zero.
	Timeout time.Duration
}

type deviceConfigRequest struct {
	EKSerial   string `json:"ek_serial,omitempty"`
	MACAddress string `json:"mac_address,omitempty"`
	EKCert     string `json:"ek_cert,omitempty"`
	EABKeyID   string `json:"eab_key_id"`
	EABHMAC    string `json:"eab_hmac"`
	Nonce      string `json:"nonce"`
}

type deviceConfigEnvelope struct {
	Code    int             `json:"code"`
	Error   string          `json:"error"`
	Success bool            `json:"success"`
	Payload json.RawMessage `json:"payload"`
}

type deviceConfigPayload struct {
	Config    json.RawMessage `json:"config"`
	Status    string          `json:"status"`
	SessionID string          `json:"session_id"`
	Nonce     string          `json:"nonce"`
}

// FetchDeviceConfig fetches the configuration document with idevid as the
// mTLS client certificate and returns its config object.
func (f *HTTPDeviceConfigFetcher) FetchDeviceConfig(ctx context.Context, idevid *x509.Certificate) ([]byte, error) {
	client, base, err := f.client(idevid)
	if err != nil {
		return nil, err
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = DefaultDeviceConfigTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	nonce, err := f.call(ctx, client, http.MethodGet, base+deviceConfigNoncePath, nil)
	if err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	if nonce.Nonce == "" {
		return nil, &MessageError{Msg: "nonce: the server returned no nonce"}
	}
	var ekCert string
	if f.EKCert != nil {
		ekCert = base64.StdEncoding.EncodeToString(f.EKCert.Raw)
	}
	body, err := json.Marshal(deviceConfigRequest{
		EKSerial:   f.EKSerial,
		MACAddress: f.MACAddress,
		EKCert:     ekCert,
		EABKeyID:   f.EABKeyID,
		EABHMAC:    f.EABHMAC,
		Nonce:      nonce.Nonce,
	})
	if err != nil {
		return nil, err
	}
	resp, err := f.call(ctx, client, http.MethodPost, base+deviceConfigPath, body)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if resp.SessionID != "" {
		return nil, &MessageError{Msg: fmt.Sprintf("config: pending operator approval (session %s)", resp.SessionID)}
	}
	if resp.Status != "ok" || len(resp.Config) == 0 || string(resp.Config) == "null" {
		return nil, &MessageError{Msg: fmt.Sprintf("config: the server delivered no configuration (status %q)", resp.Status)}
	}
	return resp.Config, nil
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

func (f *HTTPDeviceConfigFetcher) call(ctx context.Context, client *http.Client, method, target string, body []byte) (*deviceConfigPayload, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxDeviceConfigResponse))
	if err != nil {
		clear(raw)
		return nil, err
	}
	return decodeDeviceConfigResponse(res.StatusCode, raw)
}

// decodeDeviceConfigResponse decodes one device-configuration response. The
// response carries the overlay private key in base64, so raw and the
// envelope's payload copy are zeroed before it returns, whether or not the
// response decodes; the returned payload's Config is its own copy.
func decodeDeviceConfigResponse(status int, raw []byte) (*deviceConfigPayload, error) {
	defer clear(raw)
	var env deviceConfigEnvelope
	defer func() { clear(env.Payload) }()
	decodeErr := json.Unmarshal(raw, &env)
	if status != http.StatusOK || (decodeErr == nil && !env.Success) {
		msg := http.StatusText(status)
		if decodeErr == nil && env.Error != "" {
			msg = env.Error
		}
		return nil, &MessageError{Msg: fmt.Sprintf("HTTP %d: %s", status, msg)}
	}
	if decodeErr != nil {
		return nil, fmt.Errorf("decode response: %w", decodeErr)
	}
	var payload deviceConfigPayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		return nil, fmt.Errorf("decode response payload: %w", err)
	}
	return &payload, nil
}
