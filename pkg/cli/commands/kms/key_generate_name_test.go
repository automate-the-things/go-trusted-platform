package kms

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestKeyGenerate_OpensTheNameClientBeforeCreatingTheKey checks that no key is
// asked for when the client that sets its name cannot be opened: the backend
// fails every request, and the error is the client's.
func TestKeyGenerate_OpensTheNameClientBeforeCreatingTheKey(t *testing.T) {
	srv := newFakeKMSServer964()
	srv.fail = errBackend964
	f := startKMSServer964(t, srv)(cli.OutputFormatJSON)
	t.Cleanup(SetKMSClientFactory(func(*cli.BaseCommand) (quicbaassdk.KMSClient, error) { return nil, errFactory964 }))

	err := runKeyGenerate(f, "tenant-kek", "aes-256", "encrypt", false, false, "Display", "", "")
	require.ErrorIs(t, err, errFactory964)
}

// TestKeyGenerate_NameFailureSaysTheKeyExists checks that the error of a name
// that could not be set says that the key was created.
func TestKeyGenerate_NameFailureSaysTheKeyExists(t *testing.T) {
	f := startKMSServer964(t, newFakeKMSServer964())(cli.OutputFormatJSON)
	refused := errors.New("metadata refused")
	t.Cleanup(SetKMSClientFactory(func(*cli.BaseCommand) (quicbaassdk.KMSClient, error) {
		return &fakeKMSClient{updateKeyMetadataFn: func(context.Context, *kms.UpdateKeyMetadataRequest) (*kms.KeyMetadataResponse, error) {
			return nil, refused
		}}, nil
	}))

	err := runKeyGenerate(f, "tenant-kek", "aes-256", "encrypt", false, false, "Display", "", "")
	var metaErr ErrUpdateKeyMetadataFailed
	require.ErrorAs(t, err, &metaErr)
	assert.Equal(t, refused, metaErr.Err)
	assert.Contains(t, err.Error(), "key tenant-kek was created")
	assert.Contains(t, err.Error(), "metadata refused")
}
