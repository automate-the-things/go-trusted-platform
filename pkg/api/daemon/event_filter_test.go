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
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestService_StreamEvents_AppliesTheRequestFilters publishes an event each
// filter excludes and then one it admits, and expects only the second.
func TestService_StreamEvents_AppliesTheRequestFilters(t *testing.T) {
	now := time.Now()
	wanted := &platformv1.Event{
		Type:      platformv1.EventType_EVENT_TYPE_SERVICE_STARTED,
		Severity:  platformv1.EventSeverity_EVENT_SEVERITY_ERROR,
		Source:    "wanted",
		Timestamp: timestamppb.New(now),
	}
	other := &platformv1.Event{
		Type:      platformv1.EventType_EVENT_TYPE_SERVICE_STOPPED,
		Severity:  platformv1.EventSeverity_EVENT_SEVERITY_INFO,
		Source:    "other",
		Timestamp: timestamppb.New(now.Add(-time.Hour)),
	}
	for name, req := range map[string]*platformv1.StreamEventsRequest{
		"types":        {Types: []platformv1.EventType{wanted.Type}},
		"min severity": {MinSeverity: []platformv1.EventSeverity{platformv1.EventSeverity_EVENT_SEVERITY_WARNING}},
		"sources":      {Sources: []string{"wanted"}},
		"since":        {Since: timestamppb.New(now.Add(-time.Minute))},
	} {
		t.Run(name, func(t *testing.T) {
			config := DefaultConfig()
			config.EnableEvents = true
			svc, err := NewService(config)
			if err != nil {
				t.Fatalf("NewService() error: %v", err)
			}
			stream := newMockEventStreamServer(context.Background())
			subs := observeSubscriptions(svc)
			streamErr := make(chan error, 1)
			go func() { streamErr <- svc.StreamEvents(req, stream) }()
			awaitSubscribed(t, subs, 1)

			svc.PublishEvent(other)
			svc.PublishEvent(wanted)
			stream.sends.await(t, 1, "events sent to the stream")
			stream.Cancel()
			if err := <-streamErr; err != nil {
				t.Errorf("StreamEvents() error: %v", err)
			}
			sent := stream.SentEvents()
			if len(sent) == 0 || sent[0].GetSource() != "wanted" {
				t.Errorf("sent = %v, want only the matching event", sent)
			}
		})
	}
}
