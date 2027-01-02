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

package authenticode

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCov964WriteSignedClosesOutputWhenSigningFails(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "cov964-*")
	require.NoError(t, err)

	verifier := NewVerifier(context.Background(), nil).(*Signer)
	err = verifier.writeSigned(nil, out)
	assert.ErrorIs(t, err, ErrNoSigningKey)
	assert.ErrorIs(t, out.Close(), os.ErrClosed)
}

func TestCov964SPCContentMustBeASequence(t *testing.T) {
	_, cert := cov964Certificate(t, 1)
	s := &Signer{ctx: context.Background(), cert: cert, logger: logging.DefaultLogger()}
	notASequence := []byte{0x02, 0x01, 0x01}

	digest, err := s.computeAttributesDigest(notASequence, time.Now())
	assert.Nil(t, digest)
	cov964RequireMessage(t, err, "failed to extract SPC inner content")

	sig, err := s.createPKCS7SignatureWithTime(notASequence, []byte{0x01}, time.Now(), nil)
	assert.Nil(t, sig)
	cov964RequireMessage(t, err, "failed to extract SPC inner content")
}
