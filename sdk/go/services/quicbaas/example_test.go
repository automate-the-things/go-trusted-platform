// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package quicbaas_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
)

// Example stores a value and searches vectors through the platform client. It
// has no output comment, so it is compiled and not run: it needs a server.
func Example() {
	run := func(ctx context.Context, platformTLS, quicbaasTLS *tls.Config, embedding []float32) (err error) {
		client, err := platform.NewClient(ctx,
			platform.WithGRPCAddr("platform.example.com:10443"),
			platform.WithTLSConfig(platformTLS),
			platform.WithQuicBaaSAddr("quicbaas.example.com:10443"),
			platform.WithQuicBaaSTransport("grpc"),
			platform.WithQuicBaaSTLSConfig(quicbaasTLS),
		)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := client.Close(); err == nil {
				err = closeErr
			}
		}()

		db, err := client.QuicBaaS()
		if err != nil {
			return err
		}
		if _, err := db.KV().Put(ctx, &quicbaas.PutRequest{
			EntityType: "users",
			ID:         1,
			Data:       []byte("value"),
		}); err != nil {
			return err
		}
		results, err := db.Vector().SearchSimilar(ctx, &quicbaas.VectorSearchRequest{
			Namespace:   "embeddings",
			QueryVector: embedding,
			K:           10,
		})
		if err != nil {
			return err
		}
		fmt.Println(len(results.Results))
		return nil
	}

	// The two TLS configurations hold the client certificate and the CA of
	// each server.
	if err := run(context.Background(), &tls.Config{MinVersion: tls.VersionTLS13},
		&tls.Config{MinVersion: tls.VersionTLS13}, []float32{0.1, 0.2, 0.3}); err != nil {
		log.Fatal(err)
	}
}
