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

package response

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
	"gopkg.in/yaml.v2"
)

type HttpWriter interface {
	Write(w http.ResponseWriter, r *http.Request, status int, response interface{})
	WriteYaml(w http.ResponseWriter, status int, response interface{})
	WriteJson(w http.ResponseWriter, status int, response interface{})
	Success200(w http.ResponseWriter, r *http.Request, payload interface{})
	Success201(w http.ResponseWriter, r *http.Request, payload interface{})
	Success404(w http.ResponseWriter, r *http.Request, payload interface{}, err error)
	Error200(w http.ResponseWriter, r *http.Request, err error)
	Error401(w http.ResponseWriter, r *http.Request, err error)
	Error400(w http.ResponseWriter, r *http.Request, err error)
	Error404(w http.ResponseWriter, r *http.Request, err error)
	Error403(w http.ResponseWriter, r *http.Request, err error, payload interface{})
	Error500(w http.ResponseWriter, r *http.Request, err error)
	Error503(w http.ResponseWriter, r *http.Request, err error)
}

type ResponseWriter struct {
	logger  *logging.Logger
	session service.Session
	HttpWriter
}

func NewResponseWriter(
	logger *logging.Logger,
	session service.Session) HttpWriter {

	return &ResponseWriter{
		logger:  logger,
		session: session}
}

// Sets the session. When present, log messages include session info.
func (writer *ResponseWriter) SetSession(session service.Session) {
	writer.session = session
}

// Writes a response to the http client using the client accept header to determine whether to use a JSON or YAML
// serializer and content-type header. Default is JSON if a valid header can not be found.
func (writer *ResponseWriter) Write(w http.ResponseWriter, r *http.Request, status int, response interface{}) {
	acceptHeader := r.Header.Get("accept")
	if acceptHeader == "application/json" || acceptHeader == "text/json" {
		writer.WriteJson(w, status, response)
		return
	}
	if acceptHeader == "application/yaml" || acceptHeader == "text/yaml" {
		writer.WriteYaml(w, status, response)
		return
	}
	// Default to JSON for unknown accept headers
	writer.WriteJson(w, status, response)
}

// Writes a response to the http client using an application/yaml content-type header and YAML serializer
func (writer *ResponseWriter) WriteYaml(w http.ResponseWriter, status int, response interface{}) {
	yamlResponse, err := yaml.Marshal(response)
	if err != nil {
		errResponse := restwire.WebServiceResponse{Error: fmt.Sprintf("YamlWriter failed to marshal response entity %s %+v", reflect.TypeOf(response), response)}
		errBytes, err := yaml.Marshal(errResponse)
		if err != nil {
			errResponse := restwire.WebServiceResponse{Error: fmt.Sprintf("YamlWriter internal server error: %s", err.Error())}
			errBytes, _ := yaml.Marshal(errResponse)
			http.Error(w, string(errBytes), http.StatusInternalServerError)
			return
		}
		http.Error(w, string(errBytes), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.WriteHeader(status)
	w.Write(yamlResponse)

	writer.logResponse(w, status, loggedBody(response, yamlResponse))
}

// Writes a response to the http client using an application/json content-type header and JSON serializer
func (writer *ResponseWriter) WriteJson(w http.ResponseWriter, status int, response interface{}) {
	jsonResponse, err := json.Marshal(response)
	if err != nil {
		errResponse := restwire.WebServiceResponse{Error: fmt.Sprintf("ResponseWriter failed to marshal response entity %s %+v", reflect.TypeOf(response), response)}
		errBytes, err := json.Marshal(errResponse)
		if err != nil {
			errResponse := restwire.WebServiceResponse{Error: fmt.Sprintf("ResponseWriter internal server error: %s", err.Error())}
			errBytes, _ := json.Marshal(errResponse)
			http.Error(w, string(errBytes), http.StatusInternalServerError)
			return
		}
		http.Error(w, string(errBytes), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(jsonResponse)

	writer.logResponse(w, status, loggedBody(response, jsonResponse))
}

func (writer *ResponseWriter) Success200(w http.ResponseWriter, r *http.Request, payload interface{}) {
	writer.logRequest(r)
	writer.Write(w, r, http.StatusOK, restwire.WebServiceResponse{
		Code:    http.StatusOK,
		Success: true,
		Payload: payload})
}

func (writer *ResponseWriter) Success201(w http.ResponseWriter, r *http.Request, payload interface{}) {
	writer.logRequest(r)
	writer.Write(w, r, http.StatusCreated, restwire.WebServiceResponse{
		Code:    http.StatusCreated,
		Success: true,
		Payload: payload})
}

func (writer *ResponseWriter) Success404(w http.ResponseWriter, r *http.Request, payload interface{}, err error) {
	writer.logRequest(r)
	writer.Write(w, r, http.StatusNotFound, restwire.WebServiceResponse{
		Code:    http.StatusNotFound,
		Success: true,
		Error:   err.Error(),
		Payload: payload})
}

func (writer *ResponseWriter) Error200(w http.ResponseWriter, r *http.Request, err error) {
	writer.logError(r, err)
	writer.Write(w, r, http.StatusOK, restwire.WebServiceResponse{
		Code:    http.StatusOK,
		Success: false,
		Payload: err.Error()})
}

func (writer *ResponseWriter) Error401(w http.ResponseWriter, r *http.Request, err error) {
	writer.logError(r, err)
	writer.Write(w, r, http.StatusUnauthorized, restwire.WebServiceResponse{
		Code:    http.StatusUnauthorized,
		Error:   err.Error(),
		Success: false,
		Payload: nil})
}

func (writer *ResponseWriter) Error400(w http.ResponseWriter, r *http.Request, err error) {
	writer.logError(r, err)
	writer.Write(w, r, http.StatusBadRequest, restwire.WebServiceResponse{
		Code:    http.StatusBadRequest,
		Error:   err.Error(),
		Success: false,
		Payload: nil})
}

func (writer *ResponseWriter) Error404(w http.ResponseWriter, r *http.Request, err error) {
	writer.logError(r, err)
	writer.Write(w, r, http.StatusNotFound, restwire.WebServiceResponse{
		Code:    http.StatusNotFound,
		Error:   err.Error(),
		Success: false,
		Payload: nil})
}

func (writer *ResponseWriter) Error403(w http.ResponseWriter, r *http.Request, err error, payload interface{}) {
	writer.logError(r, err)
	writer.Write(w, r, http.StatusForbidden, restwire.WebServiceResponse{
		Code:    http.StatusForbidden,
		Error:   err.Error(),
		Success: false,
		Payload: payload})
}

func (writer *ResponseWriter) Error500(w http.ResponseWriter, r *http.Request, err error) {
	writer.logError(r, err)
	writer.Write(w, r, http.StatusInternalServerError, restwire.WebServiceResponse{
		Code:    http.StatusInternalServerError,
		Error:   err.Error(),
		Success: false,
		Payload: nil})
}

// Error503 answers a request whose backing service is not wired into the
// daemon. The caller may retry once the service is configured.
func (writer *ResponseWriter) Error503(w http.ResponseWriter, r *http.Request, err error) {
	writer.logError(r, err)
	writer.Write(w, r, http.StatusServiceUnavailable, restwire.WebServiceResponse{
		Code:    http.StatusServiceUnavailable,
		Error:   err.Error(),
		Success: false,
		Payload: nil})
}

func (writer *ResponseWriter) logResponse(w http.ResponseWriter, status int, response interface{}) {
	writer.logger.Debugf("header: %s, status: %d, response: %s",
		w.Header(), status, response)
}

// keyMaterial marks a response payload that carries key material (a
// plaintext or wrapped data key, or a random draw, for instance). The writer
// still sends the wrapped payload to the client, encoded exactly as the bare
// payload, but never copies its body into the debug log, where any reader of
// the logs could recover the key without access to the KMS. The marker is
// package-internal: a handler opts a payload in only through KeyMaterial.
type keyMaterial struct {
	payload interface{}
}

// KeyMaterial wraps a response payload that carries key material so the
// writer keeps its body out of the debug log. The client receives the same
// JSON or YAML body as for the bare payload.
func KeyMaterial(payload interface{}) interface{} {
	return keyMaterial{payload: payload}
}

// MarshalJSON encodes the wrapped payload as if it were bare.
func (k keyMaterial) MarshalJSON() ([]byte, error) {
	return json.Marshal(k.payload)
}

// MarshalYAML encodes the wrapped payload as if it were bare.
func (k keyMaterial) MarshalYAML() (interface{}, error) {
	return k.payload, nil
}

// redactedResponse is what the debug log shows in place of a body that
// carries key material.
const redactedResponse = "[redacted: response carries key material]"

// loggedBody returns the body to log for response: the encoded body, or the
// redaction marker when the response or its envelope payload is keyMaterial.
func loggedBody(response interface{}, encoded []byte) string {
	if carriesKeyMaterial(response) {
		return redactedResponse
	}
	switch envelope := response.(type) {
	case restwire.WebServiceResponse:
		if carriesKeyMaterial(envelope.Payload) {
			return redactedResponse
		}
	case *restwire.WebServiceResponse:
		if envelope != nil && carriesKeyMaterial(envelope.Payload) {
			return redactedResponse
		}
	}
	return string(encoded)
}

func carriesKeyMaterial(v interface{}) bool {
	switch v.(type) {
	case keyMaterial, *keyMaterial:
		return true
	}
	return false
}

func (writer *ResponseWriter) logRequest(r *http.Request) {
	if writer.session != nil {
		writer.logger.Debugf("url: %s, method: %s, remoteAddress: %s, requestUri: %s, session: %+v",
			r.URL.Path, r.Method, r.RemoteAddr, r.RequestURI, writer.session)
	} else {
		writer.logger.Debugf("url: %s, method: %s, remoteAddress: %s, requestUri: %s",
			r.URL.Path, r.Method, r.RemoteAddr, r.RequestURI)
	}
}

func (writer *ResponseWriter) logError(r *http.Request, err error) {
	if writer.session != nil {
		writer.logger.Debugf("url: %s, method: %s, remoteAddress: %s, requestUri: %s, session: %+v, error: %s",
			r.URL.Path, r.Method, r.RemoteAddr, r.RequestURI, writer.session, err)
	} else {
		writer.logger.Debugf("url: %s, method: %s, remoteAddress: %s, requestUri: %s, error: %s",
			r.URL.Path, r.Method, r.RemoteAddr, r.RequestURI, err)
	}
}
