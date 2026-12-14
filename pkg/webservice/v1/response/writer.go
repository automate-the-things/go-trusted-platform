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
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"sync"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/internal/keymaterial"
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

	if writer.debugEnabled() {
		writer.logResponse(w, status, loggedBody(response, yamlResponse))
	}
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

	if writer.debugEnabled() {
		writer.logResponse(w, status, loggedBody(response, jsonResponse))
	}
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

// debugEnabled reports whether the writer's logger records debug messages,
// the level logResponse writes at. The response body is inspected for a
// credential only when it does, so a response that is never logged costs
// no reflection walk.
func (writer *ResponseWriter) debugEnabled() bool {
	sl := writer.logger.Slog()
	return sl != nil && sl.Enabled(context.Background(), slog.LevelDebug)
}

func (writer *ResponseWriter) logResponse(w http.ResponseWriter, status int, response interface{}) {
	writer.logger.Debugf("header: %s, status: %d, response: %s",
		w.Header(), status, response)
}

// redactedResponse is what the debug log shows in place of a body that
// carries key material.
const redactedResponse = "[redacted: response carries key material]"

// carriesKeyMaterial reports whether a handler marked v with
// keymaterial.Wrap. The mark lives in a package internal to the v1 web
// service, so only its handlers can opt a payload into redaction.
func carriesKeyMaterial(v interface{}) bool {
	return keymaterial.Carries(v)
}

// loggedBody is the body logResponse records for response, whose encoded
// form is body: the body itself; redactedResponse when the response or its
// envelope payload is marked as carrying key material; or withheldBody when
// the response holds a credential (a non-empty field tagged secret:"true",
// such as a newly issued client secret), which never goes to a log.
func loggedBody(response interface{}, body []byte) string {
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
	if inspectResponse(reflect.ValueOf(response), 0) {
		return withheldBody
	}
	return string(body)
}

// withheldBody is logged in place of a response body that carries a
// credential.
const withheldBody = "<withheld: the response carries a credential>"

// inspectResponse is the walk loggedBody runs; a test replaces it to count
// the walks a write performs.
var inspectResponse = holdsSecret

// maxSecretDepth bounds the walk of holdsSecret through nested values;
// pointers and interfaces each take a level.
const maxSecretDepth = 32

// holdsSecret reports whether v, or a value nested in it, has a non-empty
// field tagged secret:"true". A subtree the walk cannot finish within
// maxSecretDepth (a composite value still to inspect at the limit, a
// reference cycle included) counts as holding one: what was not inspected
// is never logged.
func holdsSecret(v reflect.Value, depth int) bool {
	if !v.IsValid() {
		return false
	}
	if !typeMayHoldSecret(v.Type()) {
		return false
	}
	if depth > maxSecretDepth {
		return unresolvedSubtree(v)
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return false
		}
		return holdsSecret(v.Elem(), depth+1)
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < v.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			if f.Tag.Get("secret") == "true" && !v.Field(i).IsZero() {
				return true
			}
			if holdsSecret(v.Field(i), depth+1) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if holdsSecret(v.Index(i), depth+1) {
				return true
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if holdsSecret(iter.Value(), depth+1) {
				return true
			}
		}
	}
	return false
}

// secretTypes caches typeMayHoldSecret's answer per root type.
var secretTypes sync.Map // reflect.Type -> bool

// typeMayHoldSecret reports whether a value of type t can hold a field
// tagged secret:"true": a struct with such an exported field, an interface
// (its dynamic value is unknown), or a pointer, slice, array or map whose
// element can. A slice of bytes, json.RawMessage or any scalar cannot, so
// holdsSecret skips it without visiting its elements.
func typeMayHoldSecret(t reflect.Type) bool {
	if cached, ok := secretTypes.Load(t); ok {
		return cached.(bool)
	}
	may := typeMayHoldSecretIn(t, map[reflect.Type]bool{})
	secretTypes.Store(t, may)
	return may
}

// typeMayHoldSecretIn is typeMayHoldSecret's walk; visiting holds the types
// on the current path, so a recursive type ends the path that re-enters it
// (the other fields of the cycle are still inspected).
func typeMayHoldSecretIn(t reflect.Type, visiting map[reflect.Type]bool) bool {
	if visiting[t] {
		return false
	}
	switch t.Kind() {
	case reflect.Interface:
		return true
	case reflect.Pointer, reflect.Slice, reflect.Array:
		visiting[t] = true
		defer delete(visiting, t)
		return typeMayHoldSecretIn(t.Elem(), visiting)
	case reflect.Map:
		visiting[t] = true
		defer delete(visiting, t)
		return typeMayHoldSecretIn(t.Elem(), visiting)
	case reflect.Struct:
		visiting[t] = true
		defer delete(visiting, t)
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			if f.Tag.Get("secret") == "true" || typeMayHoldSecretIn(f.Type, visiting) {
				return true
			}
		}
	}
	return false
}

// unresolvedSubtree reports whether v, met at the depth limit, could still
// hold a tagged field: any non-nil pointer or interface and any struct,
// non-empty slice, array or map. A scalar holds none.
func unresolvedSubtree(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return !v.IsNil()
	case reflect.Struct:
		return v.NumField() > 0
	case reflect.Slice, reflect.Array, reflect.Map:
		return v.Len() > 0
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
