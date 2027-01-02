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

package daemon

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"strconv"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// BMCCredentialEventSource is the `source` field of the platform events that
// report the state of a stored BMC credential.
const BMCCredentialEventSource = "bmc.credential"

// credentialEventText is how each state of a credential is reported.
var credentialEventText = map[bmc.CredentialState]struct {
	kind     platformv1.EventType
	severity platformv1.EventSeverity
	message  string
}{
	bmc.CredentialUncertain: {
		platformv1.EventType_EVENT_TYPE_ERROR,
		platformv1.EventSeverity_EVENT_SEVERITY_WARNING,
		"the BMC credential of %s is uncertain: a password rotation did not finish",
	},
	bmc.CredentialRefused: {
		platformv1.EventType_EVENT_TYPE_ERROR,
		platformv1.EventSeverity_EVENT_SEVERITY_CRITICAL,
		"the BMC of %s refused the current and the pending password: no operation signs in until the stored credential is changed",
	},
	bmc.CredentialSettled: {
		platformv1.EventType_EVENT_TYPE_CONFIG_CHANGED,
		platformv1.EventSeverity_EVENT_SEVERITY_INFO,
		"the BMC credential of %s is settled: the password that signs in is the current one",
	},
}

// bmcCredentialEvent renders a change of a stored BMC credential as a platform
// event. It names the machine and holds no password.
func bmcCredentialEvent(e bmc.CredentialEvent) *platformv1.Event {
	text := credentialEventText[e.State]
	return &platformv1.Event{
		Id:        "bmc-credential-" + rand.Text(),
		Type:      text.kind,
		Severity:  text.severity,
		Timestamp: timestamppb.Now(),
		Source:    BMCCredentialEventSource,
		Message:   fmt.Sprintf(text.message, e.Name),
		Metadata: map[string]string{
			"credential": e.Name,
			"address":    e.Address,
			"profile_id": strconv.FormatUint(e.ProfileID, 10),
			"state":      string(e.State),
		},
	}
}

// settlingCredentialStore returns store as one that settles an uncertain
// credential and reports it through publish. A nil store stays nil.
func settlingCredentialStore(store bmc.CredentialStore, publish func(*platformv1.Event), logger *slog.Logger) (bmc.CredentialStore, error) {
	if store == nil {
		return nil, nil
	}
	return bmc.NewCredentialSettler(bmc.SettlerOptions{
		Store:  store,
		Notify: func(e bmc.CredentialEvent) { publish(bmcCredentialEvent(e)) },
		Logger: logger,
	})
}
