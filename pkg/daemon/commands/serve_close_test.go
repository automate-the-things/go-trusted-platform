package commands

import (
	"context"
	"os"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// closeProbe is the command's error output. App.Close signals ShutdownChan, so
// each message the run function prints records whether the app was closed by
// then.
type closeProbe struct {
	closed       chan bool
	writes       int
	closedBefore bool
}

func (p *closeProbe) Write(b []byte) (int, error) {
	p.writes++
	if len(p.closed) > 0 {
		p.closedBefore = true
	}
	return len(b), nil
}

// TestServeAndCloseApp_ClosesTheAppAfterTheRun pins that both serve modes
// close the initialized app, that the close comes after the run function has
// finished, and that the run's own error is what serve returns.
func TestServeAndCloseApp_ClosesTheAppAfterTheRun(t *testing.T) {
	cases := []struct {
		name        string
		webServices []*v1.Config
		wantPhase   string
	}{
		{name: "daemon only", wantPhase: "daemon listener configuration"},
		{name: "web services", webServices: []*v1.Config{{}}, wantPhase: "CA initialization"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Stops the daemon-only mode at its first step; the web services
			// mode stops earlier, because the app has no CA.
			t.Setenv("PLATFORMD_DAEMON_REST_PORT", "99999")
			closed := make(chan bool, 1)
			serveGlobals(t, &app.App{ShutdownChan: closed, WebServices: tc.webServices}, false, false)
			probe := &closeProbe{closed: closed}
			cmd := &cobra.Command{}
			cmd.SetOut(probe)
			cmd.SetErr(probe)

			err := serveAndCloseApp(cmd, context.Background(), make(chan os.Signal, 1), newTestLogger(), nil, nil)

			var startup ErrServeStartup
			require.ErrorAs(t, err, &startup)
			assert.Equal(t, tc.wantPhase, startup.Phase)
			assert.Len(t, closed, 1, "serve returned without closing the app")
			assert.Positive(t, probe.writes, "the run function reports its failure")
			assert.False(t, probe.closedBefore, "the app was closed while the run function was still working")
		})
	}
}

// TestServeAndCloseApp_WithoutApp pins that there is nothing to close when
// serve has no app.
func TestServeAndCloseApp_WithoutApp(t *testing.T) {
	t.Setenv("PLATFORMD_DAEMON_REST_PORT", "99999")
	serveGlobals(t, nil, false, false)
	err := serveAndCloseApp(quietCommand(), context.Background(), make(chan os.Signal, 1), newTestLogger(), nil, nil)
	var startup ErrServeStartup
	require.ErrorAs(t, err, &startup)
	assert.Equal(t, "daemon listener configuration", startup.Phase)
}
