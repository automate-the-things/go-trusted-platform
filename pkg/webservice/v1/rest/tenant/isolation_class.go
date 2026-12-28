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

package tenant

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

var (
	errBodyNotObject       = errors.New("the request body is not a JSON object")
	errIsolationClassTwice = errors.New("the request names the isolation class more than once")
)

// isolationClassWords maps the words a creation can name its class with.
var isolationClassWords = map[string]platformv1.TenantIsolationClass{
	"": platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED,
	string(tenant.IsolationClassSharedNetwork):    platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK,
	string(tenant.IsolationClassDedicatedCluster): platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER,
}

// requestedIsolationClass reads the class that the body of a creation names and
// leaves the body to be read again. The protobuf decoder drops an enum word it
// does not know, which would turn an explicit class into none, so every such
// word is refused here.
func requestedIsolationClass(r *http.Request) (platformv1.TenantIsolationClass, error) {
	const none = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED
	if r.Body == nil {
		return none, nil
	}
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return none, &protorest.ErrReadBodyFailed{Cause: err}
	}
	if err := r.Body.Close(); err != nil {
		return none, &protorest.ErrReadBodyFailed{Cause: err}
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	if len(data) == 0 {
		return none, nil
	}

	value, err := isolationClassValue(data)
	if err != nil {
		return none, &protorest.ErrInvalidJSON{Cause: err}
	}
	if value == nil {
		return none, nil
	}
	return parseIsolationClass(value)
}

// isolationClassValue returns the raw value of the class in the JSON object
// data, or nil when it has none. The key is matched in both of its spellings
// and in any case, so that no spelling of it is ignored.
func isolationClassValue(data []byte) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	start, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if start != json.Delim('{') {
		return nil, errBodyNotObject
	}
	var found json.RawMessage
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		name, _ := key.(string)
		if !strings.EqualFold(name, "isolationClass") && !strings.EqualFold(name, "isolation_class") {
			continue
		}
		if found != nil {
			return nil, errIsolationClassTwice
		}
		found = value
	}
	return found, nil
}

// parseIsolationClass reads a class given as null, as a word, as the name of an
// enum value or as its number. A number that names no class is passed on, and
// the server refuses it.
func parseIsolationClass(value json.RawMessage) (platformv1.TenantIsolationClass, error) {
	const none = platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED
	if string(value) == "null" {
		return none, nil
	}
	var number int32
	if err := json.Unmarshal(value, &number); err == nil {
		return platformv1.TenantIsolationClass(number), nil
	}
	var word string
	if err := json.Unmarshal(value, &word); err != nil {
		return none, tenant.ErrInvalidIsolationClass{Value: string(value)}
	}
	if class, ok := isolationClassWords[word]; ok {
		return class, nil
	}
	if class, ok := platformv1.TenantIsolationClass_value[word]; ok {
		return platformv1.TenantIsolationClass(class), nil
	}
	return none, tenant.ErrInvalidIsolationClass{Value: word}
}
