package vtpm

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/stretchr/testify/require"
)

var errInjectedFault = errors.New("injected tpm command failure")

// faultTPM forwards commands to inner and counts them, failing the one command
// at position failAt (1-based). A failAt of 0 injects nothing.
type faultTPM struct {
	inner  transport.TPM
	sent   atomic.Int32
	failAt atomic.Int32
}

func newFaultTPM(t *testing.T) *faultTPM {
	t.Helper()
	return &faultTPM{inner: transport.FromReadWriter(newSimulator(t))}
}

func (f *faultTPM) Send(command []byte) ([]byte, error) {
	if f.sent.Add(1) == f.failAt.Load() {
		return nil, errInjectedFault
	}
	return f.inner.Send(command)
}

// arm resets the command count and fails the command at position failAt.
func (f *faultTPM) arm(failAt int32) {
	f.failAt.Store(failAt)
	f.sent.Store(0)
}

// sweepCommandFailures runs op fault-free from the state setup builds, records
// the number N of TPM commands it issues and hands its result to verify. Then,
// for every position 1..N, it rebuilds that state, fails the command at the
// position and requires op to return an error that check accepts: a nil error
// means op swallowed the failure, and fails the test naming the position.
func sweepCommandFailures(t *testing.T, tpm *faultTPM, setup func(t *testing.T), op func() error,
	verify func(t *testing.T), check func(t *testing.T, err error),
) {
	t.Helper()
	defer tpm.arm(0)

	tpm.arm(0)
	setup(t)
	tpm.arm(0)
	require.NoError(t, op(), "fault-free run")
	commands := tpm.sent.Load()
	require.Positive(t, commands, "op issued no TPM commands")
	verify(t)

	for position := int32(1); position <= commands; position++ {
		tpm.arm(0)
		setup(t)
		tpm.arm(position)
		err := op()
		if err == nil {
			t.Errorf("failure injected at command %d of %d: op returned nil", position, commands)
			continue
		}
		check(t, err)
	}
	t.Logf("swept %d command positions", commands)
}

// undefineNVIndex removes nvIndex from the TPM when it is defined.
func undefineNVIndex(t *testing.T, tpm transport.TPM, nvIndex uint32) {
	t.Helper()
	handle := tpm2.TPMHandle(nvIndex)
	public, err := tpm2.NVReadPublic{NVIndex: handle}.Execute(tpm)
	if isNVUndefinedError(err) {
		return
	}
	require.NoError(t, err)
	_, err = tpm2.NVUndefineSpace{
		AuthHandle: tpm2.TPMRHPlatform,
		NVIndex:    nvNamedHandle{handle: handle, name: public.NVName},
	}.Execute(tpm)
	require.NoError(t, err)
}

// serveTPMOnSocket serves tpm on a unix socket until the test ends.
func serveTPMOnSocket(t *testing.T, tpm transport.TPM) string {
	t.Helper()

	socketPath := filepath.Join(shortSocketDir(t), "swtpm.sock")
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)

	var (
		mu     sync.Mutex
		conns  []net.Conn
		served sync.WaitGroup
	)
	served.Add(1)
	go func() {
		defer served.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			serveTPMConnection(t, tpm, conn)
		}
	}()
	t.Cleanup(func() {
		require.NoError(t, listener.Close())
		mu.Lock()
		for _, conn := range conns {
			// Most connections are already closed by the client.
			if err := conn.Close(); err != nil {
				t.Logf("close TPM connection: %v", err)
			}
		}
		mu.Unlock()
		served.Wait()
	})
	return socketPath
}

func requireInjectorError(t *testing.T, err error) {
	t.Helper()
	var injectErr ErrEKCertInjectionFailed
	var writeErr ErrNVRAMWriteFailed
	require.True(t, errors.As(err, &injectErr) || errors.As(err, &writeErr), "untyped error: %v", err)
}

func TestCoverage964_EKCertInjectorCommandFailures(t *testing.T) {
	ctx := context.Background()
	tpm := newFaultTPM(t)
	socketPath := serveTPMOnSocket(t, tpm)
	injector := NewEKCertInjector(socketPath, nil)
	cert := newTestEKCertificate(t, 0)
	oldCert := newTestEKCertificate(t, 0)
	nvIndex := EKAlgorithmRSA.NVIndex()

	directFailure := func(t *testing.T, err error) {
		requireInjectorError(t, err)
		require.ErrorIs(t, err, errInjectedFault)
	}
	socketFailure := func(t *testing.T, err error) {
		var injectErr ErrEKCertInjectionFailed
		require.ErrorAs(t, err, &injectErr)
	}
	undefined := func(t *testing.T) { undefineNVIndex(t, tpm, nvIndex) }
	holding := func(c *x509.Certificate) func(t *testing.T) {
		return func(t *testing.T) {
			require.NoError(t, injector.writeCertificate(tpm, c, EKAlgorithmRSA))
		}
	}
	readsBack := func(t *testing.T) {
		stored, err := injector.readCertificate(tpm, nvIndex)
		require.NoError(t, err)
		require.Equal(t, cert.Raw, stored.Raw)
	}
	write := func() error { return injector.writeCertificate(tpm, cert, EKAlgorithmRSA) }

	t.Run("write to an undefined index", func(t *testing.T) {
		sweepCommandFailures(t, tpm, undefined, write, readsBack, directFailure)
	})
	t.Run("write over a defined index", func(t *testing.T) {
		sweepCommandFailures(t, tpm, holding(oldCert), write, readsBack, directFailure)
	})
	t.Run("read", func(t *testing.T) {
		var stored *x509.Certificate
		sweepCommandFailures(t, tpm, holding(cert), func() error {
			var err error
			stored, err = injector.readCertificate(tpm, nvIndex)
			return err
		}, func(t *testing.T) {
			require.Equal(t, cert.Raw, stored.Raw)
		}, directFailure)
	})
	t.Run("read over the socket", func(t *testing.T) {
		var stored *x509.Certificate
		sweepCommandFailures(t, tpm, holding(cert), func() error {
			var err error
			stored, err = injector.ReadCertificate(ctx, EKAlgorithmRSA)
			return err
		}, func(t *testing.T) {
			require.Equal(t, cert.Raw, stored.Raw)
		}, socketFailure)
	})
	t.Run("exists check over the socket", func(t *testing.T) {
		var exists bool
		var stored *x509.Certificate
		sweepCommandFailures(t, tpm, holding(cert), func() error {
			var err error
			exists, stored, err = injector.CheckEKCertificateExists(ctx, EKAlgorithmRSA)
			return err
		}, func(t *testing.T) {
			require.True(t, exists)
			require.Equal(t, cert.Raw, stored.Raw)
		}, socketFailure)
	})
	t.Run("index holding no certificate", func(t *testing.T) {
		garbage := []byte("not a certificate")
		require.NoError(t, injector.defineNVSpace(tpm, nvIndex, uint16(len(garbage))))
		name, err := injector.getNVName(tpm, nvIndex)
		require.NoError(t, err)
		require.NoError(t, injector.writeNVData(tpm, nvIndex, name, garbage, 1024))

		_, err = injector.readCertificate(tpm, nvIndex)
		var injectErr ErrEKCertInjectionFailed
		require.ErrorAs(t, err, &injectErr)

		exists, stored, err := injector.CheckEKCertificateExists(ctx, EKAlgorithmRSA)
		require.NoError(t, err)
		require.True(t, exists, "a defined index with data must not be overwritten")
		require.Nil(t, stored)
	})
}
