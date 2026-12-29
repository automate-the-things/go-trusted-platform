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

package main

import (
	"encoding/json"
	"fmt"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// ProxyBinding exposes the proxy service's route, pool and status
// operations to the Wails frontend.
type ProxyBinding struct {
	logger *slog.Logger
	conn   *ConnectionBinding
}

// NewProxyBinding creates a new ProxyBinding.
func NewProxyBinding(logger *slog.Logger, conn *ConnectionBinding) *ProxyBinding {
	return &ProxyBinding{logger: logger, conn: conn}
}

// getClient returns the proxy client of the current connection, or an error
// when there is no connection or it does not serve the proxy (a closed
// client serves no services).
func (b *ProxyBinding) getClient() (platformv1.ProxyServiceClient, error) {
	cl, err := b.conn.loadClient()
	if err != nil {
		return nil, err
	}
	proxy := (*cl).Proxy()
	if proxy == nil {
		return nil, &ServiceUnavailableError{Service: "Proxy"}
	}
	return proxy, nil
}

// proxyCallError returns the error of a proxy call. A connection that is open
// to a daemon without the proxy service answers Unimplemented; that refusal
// also names the service, and keeps its code and text. Any other error is the
// service's own and is returned unchanged.
func proxyCallError(err error) error {
	if status.Code(err) != codes.Unimplemented {
		return err
	}
	return fmt.Errorf("%w: %w", &ServiceUnavailableError{Service: "Proxy"}, err)
}

// decodeProxyRequest decodes body, the request in protojson form, into msg.
// An unknown field or a value of the wrong type is refused, so a misspelt
// setting never reaches the service as a request without it.
func decodeProxyRequest(body map[string]interface{}, msg proto.Message) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("platformctl: encode the %s body: %w", msg.ProtoReflect().Descriptor().Name(), err)
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(raw, msg); err != nil {
		return fmt.Errorf("platformctl: decode the %s body: %w", msg.ProtoReflect().Descriptor().Name(), err)
	}
	return nil
}

// CreateRoute creates a proxy route from a CreateProxyRouteRequest body.
func (b *ProxyBinding) CreateRoute(body map[string]interface{}) (map[string]interface{}, error) {
	req := &platformv1.CreateProxyRouteRequest{}
	if err := decodeProxyRequest(body, req); err != nil {
		return nil, err
	}
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.CreateRoute(b.conn.ctx, req)
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// GetRoute returns the proxy route with the given id.
func (b *ProxyBinding) GetRoute(id string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.GetRoute(b.conn.ctx, &platformv1.GetProxyRouteRequest{Id: id})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// UpdateRoute updates a proxy route from an UpdateProxyRouteRequest body. The
// request id may be left out when the route carries it: the REST transport
// builds its URL from the request id. Two ids that differ are sent as given,
// and the service refuses them.
func (b *ProxyBinding) UpdateRoute(body map[string]interface{}) (map[string]interface{}, error) {
	req := &platformv1.UpdateProxyRouteRequest{}
	if err := decodeProxyRequest(body, req); err != nil {
		return nil, err
	}
	if req.GetId() == "" {
		req.Id = req.GetRoute().GetId()
	}
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.UpdateRoute(b.conn.ctx, req)
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// DeleteRoute deletes the proxy route with the given id.
func (b *ProxyBinding) DeleteRoute(id string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.DeleteRoute(b.conn.ctx, &platformv1.DeleteProxyRouteRequest{Id: id})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// ListRoutes returns every proxy route.
func (b *ProxyBinding) ListRoutes() (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.ListRoutes(b.conn.ctx, &platformv1.ListProxyRoutesRequest{})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// CreatePool creates a backend pool from a CreateProxyPoolRequest body.
func (b *ProxyBinding) CreatePool(body map[string]interface{}) (map[string]interface{}, error) {
	req := &platformv1.CreateProxyPoolRequest{}
	if err := decodeProxyRequest(body, req); err != nil {
		return nil, err
	}
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.CreatePool(b.conn.ctx, req)
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// GetPool returns the backend pool with the given id.
func (b *ProxyBinding) GetPool(id string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.GetPool(b.conn.ctx, &platformv1.GetProxyPoolRequest{Id: id})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// UpdatePool updates a backend pool from an UpdateProxyPoolRequest body. The
// request id is taken from the pool when it is left out, as UpdateRoute does.
func (b *ProxyBinding) UpdatePool(body map[string]interface{}) (map[string]interface{}, error) {
	req := &platformv1.UpdateProxyPoolRequest{}
	if err := decodeProxyRequest(body, req); err != nil {
		return nil, err
	}
	if req.GetId() == "" {
		req.Id = req.GetPool().GetId()
	}
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.UpdatePool(b.conn.ctx, req)
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// DeletePool deletes the backend pool with the given id.
func (b *ProxyBinding) DeletePool(id string) (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.DeletePool(b.conn.ctx, &platformv1.DeleteProxyPoolRequest{Id: id})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// ListPools returns every backend pool.
func (b *ProxyBinding) ListPools() (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.ListPools(b.conn.ctx, &platformv1.ListProxyPoolsRequest{})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// GetProxyConfig returns the merged route and pool configuration and its
// version.
func (b *ProxyBinding) GetProxyConfig() (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.GetProxyConfig(b.conn.ctx, &platformv1.GetProxyConfigRequest{})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// GetProxyStatus returns the configuration version, the route and pool
// counts and the last update time.
func (b *ProxyBinding) GetProxyStatus() (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.GetProxyStatus(b.conn.ctx, &platformv1.GetProxyStatusRequest{})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// ReloadProxyConfig bumps the configuration version so gateways pick up the
// current configuration.
func (b *ProxyBinding) ReloadProxyConfig() (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.ReloadProxyConfig(b.conn.ctx, &platformv1.ReloadProxyConfigRequest{})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}

// GetZoneMatrix returns the SDN zone names and the allowed traffic pairs
// that route zone requirements are checked against.
func (b *ProxyBinding) GetZoneMatrix() (map[string]interface{}, error) {
	cl, err := b.getClient()
	if err != nil {
		return nil, err
	}
	resp, err := cl.GetZoneMatrix(b.conn.ctx, &platformv1.GetProxyZoneMatrixRequest{})
	if err != nil {
		return nil, proxyCallError(err)
	}
	return protoToMap(resp)
}
