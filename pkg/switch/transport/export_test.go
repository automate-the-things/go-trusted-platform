package transport

import (
	"context"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/keys"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/session"
)

// SSHWatch is the SSH transport with a record of the keys it loaded and the
// dials it made.
type SSHWatch struct {
	*sshTransport
	Keys  []*keys.Key
	Dials int
}

// NewSSHWatch returns the SSH transport of production, watched.
func NewSSHWatch() *SSHWatch {
	w := &SSHWatch{sshTransport: newSSHTransport()}
	loadKey, dial := w.loadKey, w.dial
	w.loadKey = func(ctx context.Context, path string) (*keys.Key, error) {
		key, err := loadKey(ctx, path)
		if err == nil {
			w.Keys = append(w.Keys, key)
		}
		return key, err
	}
	w.dial = func(ctx context.Context, req session.DialRequest) (session.Session, error) {
		w.Dials++
		return dial(ctx, req)
	}
	return w
}
