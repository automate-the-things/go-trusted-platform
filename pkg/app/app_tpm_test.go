package app

import (
	"context"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// errQuoteRefused is the failure quoteCA reports for a refused step.
type errQuoteRefused struct{ step string }

func (e errQuoteRefused) Error() string { return "quote refused at " + e.step }

// quoteCA verifies and imports local attestations, recording what it was
// given and failing the step it is told to fail.
type quoteCA struct {
	quicbaasca.CACertificateAuthority
	verifyErr, importErr error

	verifiedNonces [][]byte
	imported       []*xkmssdk.Quote
}

func (c *quoteCA) VerifyQuote(_ *xkmssdk.KeyAttributes, _ *xkmssdk.Quote, nonce []byte) error {
	c.verifiedNonces = append(c.verifiedNonces, nonce)
	return c.verifyErr
}

func (c *quoteCA) ImportLocalAttestation(_ context.Context, _ *xkmssdk.KeyAttributes, quote *xkmssdk.Quote) error {
	c.imported = append(c.imported, quote)
	return c.importErr
}

// propertiesTPM answers FixedProperties and counts how often it is asked.
type propertiesTPM struct {
	xkmssdk.TrustedPlatformModule
	props *xkmssdk.PropertiesFixed
	err   error
	calls int
}

func (p *propertiesTPM) FixedProperties() (*xkmssdk.PropertiesFixed, error) {
	p.calls++
	return p.props, p.err
}

func TestCoverage964d_TPMManufacturerCode(t *testing.T) {
	t.Run("cached code wins over the TPM", func(t *testing.T) {
		tpm := &propertiesTPM{props: &xkmssdk.PropertiesFixed{ManufacturerCode: "IBM"}}
		a := &App{Logger: logging.DefaultLogger(), TPM: tpm, tpmManufacturerCode: "STM"}
		assert.Equal(t, "STM", a.TPMManufacturerCode())
		assert.Zero(t, tpm.calls)
	})
	t.Run("no TPM", func(t *testing.T) {
		assert.Empty(t, (&App{}).TPMManufacturerCode())
	})
	t.Run("read once and cached", func(t *testing.T) {
		tpm := &propertiesTPM{props: &xkmssdk.PropertiesFixed{ManufacturerCode: "IBM"}}
		a := &App{Logger: logging.DefaultLogger(), TPM: tpm}
		assert.Equal(t, "IBM", a.TPMManufacturerCode())
		assert.Equal(t, "IBM", a.TPMManufacturerCode())
		assert.Equal(t, 1, tpm.calls)
	})
	t.Run("properties unavailable", func(t *testing.T) {
		tpm := &propertiesTPM{err: errQuoteRefused{step: "properties"}}
		a := &App{Logger: logging.DefaultLogger(), TPM: tpm}
		assert.Empty(t, a.TPMManufacturerCode())
		assert.Empty(t, a.TPMManufacturerCode())
		assert.Equal(t, 2, tpm.calls, "a failed read is not cached")
	})
	t.Run("no properties and no error", func(t *testing.T) {
		tpm := &propertiesTPM{}
		a := &App{Logger: logging.DefaultLogger(), TPM: tpm}
		assert.Empty(t, a.TPMManufacturerCode())
		assert.Equal(t, 1, tpm.calls)
	})
}

func TestCoverage964d_VerifyLocalQuote(t *testing.T) {
	ctx := context.Background()
	nonce := []byte("nonce-1")
	quote := xkmssdk.Quote{Nonce: nonce}

	t.Run("verified and imported", func(t *testing.T) {
		ca := &quoteCA{}
		a := &App{CA: ca}
		require.NoError(t, a.VerifyLocalQuote(ctx, &xkmssdk.KeyAttributes{}, quote, nonce))
		assert.Equal(t, [][]byte{nonce}, ca.verifiedNonces)
		require.Len(t, ca.imported, 1)
		assert.Equal(t, nonce, ca.imported[0].Nonce)
	})
	t.Run("a bad signature is not imported", func(t *testing.T) {
		refused := errQuoteRefused{step: "verify"}
		ca := &quoteCA{verifyErr: refused}
		a := &App{CA: ca}
		err := a.VerifyLocalQuote(ctx, &xkmssdk.KeyAttributes{}, quote, nonce)
		require.ErrorIs(t, err, ErrInvalidLocalAttestationSignature)
		require.ErrorIs(t, err, refused)
		assert.Contains(t, err.Error(), "quote refused at verify")
		assert.Empty(t, ca.imported)
	})
	t.Run("the import fails", func(t *testing.T) {
		refused := errQuoteRefused{step: "import"}
		ca := &quoteCA{importErr: refused}
		a := &App{CA: ca}
		err := a.VerifyLocalQuote(ctx, &xkmssdk.KeyAttributes{}, quote, nonce)
		require.ErrorAs(t, err, new(*WrappedError))
		require.ErrorIs(t, err, refused)
		assert.NotErrorIs(t, err, ErrInvalidLocalAttestationSignature)
		assert.Len(t, ca.imported, 1)
	})
}
