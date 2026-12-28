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

package bmc

import (
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// grpcHandshakeFailure is the text gRPC puts in the Unavailable status of a
// call whose connection failed in the TLS handshake. gRPC keeps no typed
// cause for it.
const grpcHandshakeFailure = "authentication handshake failed"

// refuseTLS12Platformd makes every verb below cmd report a platformd without
// TLS 1.3 as bmc.ErrTLS13Required, as the REST and standalone verbs do.
func refuseTLS12Platformd(cmd *cobra.Command, getFlags func() *cli.CommonFlags) {
	if run := cmd.RunE; run != nil {
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			return grpcTLS13Refusal(getFlags, run(cmd, args))
		}
	}
	for _, sub := range cmd.Commands() {
		refuseTLS12Platformd(sub, getFlags)
	}
}

// grpcTLS13Refusal returns err as bmc.ErrTLS13Required, naming the platformd
// address of the current context, when err is a gRPC handshake the peer
// refused for its TLS version. Every other error is returned unchanged; a
// status platformd itself sent, such as one about a controller's TLS version,
// is not a refusal by platformd.
func grpcTLS13Refusal(getFlags func() *cli.CommonFlags, err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.Unavailable || !strings.Contains(st.Message(), grpcHandshakeFailure) {
		return err
	}
	return bmc.TLS13Refusal(platformdGRPCAddr(getFlags), err)
}

// platformdGRPCAddr returns the gRPC address of the current context, or
// "platformd" when the context names none.
func platformdGRPCAddr(getFlags func() *cli.CommonFlags) string {
	const unnamed = "platformd"
	flags := getFlags()
	if flags == nil || flags.GetContext == nil {
		return unnamed
	}
	ctx, err := flags.GetContext()
	switch {
	case err != nil || ctx == nil:
		return unnamed
	case ctx.Remote != nil && ctx.Remote.Server != "":
		return ctx.Remote.Server
	case ctx.Local != nil && ctx.Local.GRPCAddr != "":
		return ctx.Local.GRPCAddr
	default:
		return unnamed
	}
}
