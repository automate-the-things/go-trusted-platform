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

package dns

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
)

// TestZoneTransfer_LargerThanOneMessage: a zone that does not fit one 64 KiB
// DNS message reaches the secondary whole, signed and in order.
func TestZoneTransfer_LargerThanOneMessage(t *testing.T) {
	const keyName = "secondary1."
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	withTransferKeys(t, map[string]string{keyName: secret})

	zone := testTransferZone()
	for i := 0; i < 5000; i++ {
		zone.RecordSet.ARecords = append(zone.RecordSet.ARecords, &entities.ARecord{
			Name:  fmt.Sprintf("h%d", i),
			Value: fmt.Sprintf("198.18.%d.%d", i/250, i%250+1),
			TTL:   3600,
		})
	}
	want := BuildZoneTransfer(zone)

	cp := TrustedPlatformPlugin{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ready := make(chan struct{})
	srv := &dns.Server{
		Listener: listener,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			_, _ = cp.handleZoneTransfer(context.Background(), w, r, zone, dns.Fqdn(r.Question[0].Name))
		}),
		TsigSecret:        map[string]string{keyName: secret},
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })

	tr := &dns.Transfer{TsigSecret: map[string]string{keyName: secret}}
	m := new(dns.Msg)
	m.SetAxfr("example.com.")
	m.SetTsig(keyName, dns.HmacSHA256, tsigFudge, time.Now().Unix())
	ch, err := tr.In(m, listener.Addr().String())
	if err != nil {
		t.Fatalf("transfer.In: %v", err)
	}
	var got []dns.RR
	var transferErr error
	for env := range ch {
		if env.Error != nil {
			transferErr = env.Error
			continue
		}
		got = append(got, env.RR...)
	}
	if transferErr != nil {
		t.Fatalf("transfer: %v", transferErr)
	}

	if len(got) != len(want) {
		t.Fatalf("transferred %d records, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].String() != want[i].String() {
			t.Fatalf("record %d = %q, want %q", i, got[i], want[i])
		}
	}
}
