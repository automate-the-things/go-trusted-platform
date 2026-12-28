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

package provision

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

// validateProvisionFlags validates that all required provisioning flags are set.
func validateProvisionFlags(flags *provisionFlags) error {
	if flags.serverURL == "" {
		return ErrServerURLRequired{}
	}
	if flags.ekSerial == "" {
		return ErrEKSerialRequired{}
	}
	if flags.mac == "" {
		return ErrMACRequired{}
	}
	if flags.eabKID == "" {
		return ErrEABKIDRequired{}
	}
	if flags.eabHMAC == "" {
		return ErrEABHMACRequired{}
	}
	if flags.output == "" {
		return ErrOutputRequired{}
	}
	return nil
}

// buildConfigRequest creates the config request from the provision flags, the
// nonce and the EK certificate as readEKCert returns it.
func buildConfigRequest(flags *provisionFlags, nonce, ekCert string) configdelivery.ConfigRequest {
	return configdelivery.ConfigRequest{
		EKSerial:   flags.ekSerial,
		MACAddress: flags.mac,
		EKCert:     ekCert,
		EABKeyID:   flags.eabKID,
		EABHMAC:    flags.eabHMAC,
		Nonce:      nonce,
	}
}

// readEKCert returns the certificate in the PEM or DER file at path in the
// form the server takes, standard base64 of the DER. No path is no
// certificate: only a profile bound to an EK needs one.
func readEKCert(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	der, err := os.ReadFile(path)
	if err != nil {
		return "", ErrEKCertInvalid{Path: path, Cause: err}
	}
	if block, _ := pem.Decode(der); block != nil {
		der = block.Bytes
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return "", ErrEKCertInvalid{Path: path, Cause: err}
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// readPayload decodes the payload of a REST answer into payload, which must be
// a pointer. An answer that reports a failure is an ErrUnexpectedStatus.
func readPayload(resp *http.Response, payload any) error {
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return ErrUnexpectedStatus{StatusCode: resp.StatusCode, Body: string(body)}
	}
	envelope := restwire.WebServiceResponse{Payload: payload}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return ErrResponseDecodeFailed{Cause: err}
	}
	if !envelope.Success {
		return ErrUnexpectedStatus{StatusCode: resp.StatusCode, Body: envelope.Error}
	}
	return nil
}

// decodeConfig decodes a delivered or pending configuration answer. The
// configuration arrives as JSON; the Config of the result is the same document
// as YAML text, or nil when the answer has none.
func decodeConfig(payload []byte) (*configdelivery.ConfigResponse, error) {
	var document json.RawMessage
	answer := configdelivery.ConfigResponse{Config: &document}
	if err := json.Unmarshal(payload, &answer); err != nil {
		return nil, ErrResponseDecodeFailed{Cause: err}
	}
	answer.Config = nil

	// JSON is YAML, and read as YAML a whole number stays one.
	var config any
	if err := yaml.Unmarshal(document, &config); err != nil {
		return nil, ErrResponseDecodeFailed{Cause: err}
	}
	switch config := config.(type) {
	case nil:
	case string:
		answer.Config = config
	default:
		text, err := yaml.Marshal(config)
		if err != nil {
			return nil, ErrResponseDecodeFailed{Cause: err}
		}
		answer.Config = string(text)
	}
	return &answer, nil
}

// fetchNonce retrieves a nonce from the provisioning server.
func fetchNonce(ctx context.Context, client *http.Client, serverURL string) (string, error) {
	nonceURL := strings.TrimRight(serverURL, "/") + "/api/v1/provisioning/config/nonce"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, nonceURL, nil)
	if err != nil {
		return "", ErrNonceFetchFailed{URL: nonceURL, Cause: err}
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", ErrNonceFetchFailed{URL: nonceURL, Cause: err}
	}
	defer resp.Body.Close()

	var nonce configdelivery.NonceResponse
	if err := readPayload(resp, &nonce); err != nil {
		return "", err
	}
	return nonce.Nonce, nil
}

// sendConfigRequest sends the config request to the server. The answer is
// either the configuration or, for a device the server does not know, the
// session an operator has to fulfil; the other result is nil.
func sendConfigRequest(ctx context.Context, client *http.Client, serverURL string, cfgReq configdelivery.ConfigRequest) (*configdelivery.ConfigResponse, *configdelivery.PendingResponse, error) {
	configURL := strings.TrimRight(serverURL, "/") + "/api/v1/provisioning/config"

	body, err := json.Marshal(cfgReq)
	if err != nil {
		return nil, nil, ErrConfigRequestFailed{URL: configURL, Cause: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, configURL, bytes.NewReader(body))
	if err != nil {
		return nil, nil, ErrConfigRequestFailed{URL: configURL, Cause: err}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, ErrConfigRequestFailed{URL: configURL, Cause: err}
	}
	defer resp.Body.Close()

	var payload json.RawMessage
	if err := readPayload(resp, &payload); err != nil {
		return nil, nil, err
	}

	var pending configdelivery.PendingResponse
	if err := json.Unmarshal(payload, &pending); err != nil {
		return nil, nil, ErrResponseDecodeFailed{Cause: err}
	}
	if pending.SessionID != "" {
		return nil, &pending, nil
	}
	config, err := decodeConfig(payload)
	return config, nil, err
}

// pollSession asks the server once for the configuration of a session. The
// status of the answer is statusPending until an operator fulfils it.
func pollSession(ctx context.Context, client *http.Client, serverURL, sessionID string) (*configdelivery.ConfigResponse, error) {
	pollURL := strings.TrimRight(serverURL, "/") + "/api/v1/provisioning/sessions/" + url.PathEscape(sessionID) + "/poll"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		return nil, ErrPollFailed{SessionID: sessionID, Cause: err}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrPollFailed{SessionID: sessionID, Cause: err}
	}
	defer resp.Body.Close()

	var payload json.RawMessage
	if err := readPayload(resp, &payload); err != nil {
		return nil, err
	}
	return decodeConfig(payload)
}

// sessionURL returns the whole address of a session. A server that has no
// public address configured answers a path, which is relative to the server
// the device asked.
func sessionURL(serverURL, provisionURL string) (string, error) {
	base, err := url.Parse(serverURL)
	if err != nil {
		return "", ErrSessionURLInvalid{Cause: err}
	}
	address, err := base.Parse(provisionURL)
	if err != nil {
		return "", ErrSessionURLInvalid{Cause: err}
	}
	return address.String(), nil
}

// writeConfig writes the configuration of an answer whose status is statusOK.
func writeConfig(answer *configdelivery.ConfigResponse, outputPath string) error {
	text, ok := answer.Config.(string)
	if !ok {
		return ErrNoConfigDelivered{}
	}
	return writeConfigToFile(text, outputPath)
}

// writeConfigToFile writes the config YAML content to the specified output path.
func writeConfigToFile(configYAML, outputPath string) error {
	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return ErrConfigWriteFailed{Path: outputPath, Cause: err}
	}

	if err := os.WriteFile(outputPath, []byte(configYAML), 0600); err != nil {
		return ErrConfigWriteFailed{Path: outputPath, Cause: err}
	}

	return nil
}
