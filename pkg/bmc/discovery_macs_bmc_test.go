package bmc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
)

var errFakeTrustStoreDown = errors.New("fake TLS provider: trust store unavailable")

// interceptMux serves overrides by exact path and everything else from
// inner, so one interface of a multi-NIC fake can be reshaped or failed.
func interceptMux(inner *http.ServeMux, overrides map[string]http.HandlerFunc) *http.ServeMux {
	outer := http.NewServeMux()
	outer.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if h, ok := overrides[r.URL.Path]; ok {
			h(w, r)
			return
		}
		inner.ServeHTTP(w, r)
	})
	return outer
}

func failWith(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forced failure", status)
	}
}

func TestDiscoverMACs_EthernetInterfaceWalk(t *testing.T) {
	const ifacePath = "/redfish/v1/Systems/1/EthernetInterfaces/"
	tests := []struct {
		name      string
		macs      []string
		overrides map[string]http.HandlerFunc
		protocol  Protocol
		want      []string
		wantErr   bool
		// wantUnsupported wants ErrMACDiscoveryUnsupported for Redfish.
		wantUnsupported bool
		// wantFailed is the resource ErrMACRead names, when it is wanted.
		wantFailed string
	}{
		{
			// Regression: the default was applied to a local only, and the
			// Redfish client rejected the caller's unset protocol.
			name:     "empty protocol walks Redfish",
			macs:     []string{"AA:BB:CC:00:00:01"},
			protocol: "",
			want:     []string{"AA:BB:CC:00:00:01"},
		},
		{
			name:     "same MAC in another case is reported once",
			protocol: ProtocolRedfish,
			macs:     []string{"AA:BB:CC:00:00:01", "aa:bb:cc:00:00:01", "AA:BB:CC:00:00:02"},
			want:     []string{"AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"},
		},
		{
			name:       "an unreadable interface fails the read",
			protocol:   ProtocolRedfish,
			macs:       []string{"AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"},
			overrides:  map[string]http.HandlerFunc{ifacePath + "1": failWith(http.StatusNotFound)},
			wantFailed: ifacePath + "1",
		},
		{
			name:       "interface collection fails",
			protocol:   ProtocolRedfish,
			macs:       []string{"AA:BB:CC:00:00:01"},
			overrides:  map[string]http.HandlerFunc{"/redfish/v1/Systems/1/EthernetInterfaces": failWith(http.StatusInternalServerError)},
			wantFailed: "/redfish/v1/Systems/1/EthernetInterfaces",
		},
		{
			name:            "no interface collection",
			protocol:        ProtocolRedfish,
			macs:            []string{"AA:BB:CC:00:00:01"},
			overrides:       map[string]http.HandlerFunc{"/redfish/v1/Systems/1/EthernetInterfaces": failWith(http.StatusNotFound)},
			wantUnsupported: true,
		},
		{
			name:            "interface collection not implemented",
			protocol:        ProtocolRedfish,
			macs:            []string{"AA:BB:CC:00:00:01"},
			overrides:       map[string]http.HandlerFunc{"/redfish/v1/Systems/1/EthernetInterfaces": failWith(http.StatusNotImplemented)},
			wantUnsupported: true,
		},
		{
			name:     "empty interface collection",
			protocol: ProtocolRedfish,
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port, ts := startTLSMux(t, interceptMux(multiNICRedfishMux(tt.macs), tt.overrides))
			defer ts.Close()

			got, err := DiscoverMACs(context.Background(), &Config{
				Address:  host,
				Port:     port,
				Protocol: tt.protocol,
				Username: "admin",
				Password: "pass",
				TLS:      tlsProviderFromTLSServer(ts),
			}, newTestLogger())
			if tt.wantFailed != "" {
				requireMACRead(t, err, tt.wantFailed)
				return
			}
			if tt.wantUnsupported {
				var unsupported ErrMACDiscoveryUnsupported
				if !errors.As(err, &unsupported) || unsupported.Protocol != ProtocolRedfish {
					t.Fatalf("error = %v, want ErrMACDiscoveryUnsupported for Redfish", err)
				}
				return
			}
			if tt.wantErr {
				var notFound ErrMACNotFound
				if !errors.As(err, &notFound) || notFound.Address != host {
					t.Fatalf("error = %v, want ErrMACNotFound for %s", err, host)
				}
				return
			}
			if err != nil {
				t.Fatalf("DiscoverMACs: %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("MACs = %v, want %v", got, tt.want)
			}
		})
	}
}

// requireMACRead fails the test unless err is ErrMACRead for path, and returns
// it.
func requireMACRead(t *testing.T, err error, path string) ErrMACRead {
	t.Helper()
	var read ErrMACRead
	if !errors.As(err, &read) || read.Path != path || read.Cause == nil {
		t.Fatalf("error = %v, want ErrMACRead at %q with its cause", err, path)
	}
	return read
}

// interfacePages serves the EthernetInterfaces collection of a machine with
// macs one member to a page. link writes the nextLink to a page number, which
// starts at 1.
func interfacePages(macs []string, link func(page int) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := 1
		if q := r.URL.Query().Get("$skip"); q != "" {
			skip, err := strconv.Atoi(q)
			if err != nil || skip >= len(macs) {
				http.Error(w, "no such page", http.StatusBadRequest)
				return
			}
			page = skip + 1
		}
		reply := map[string]any{
			"Members@odata.count": len(macs),
			"Members":             []map[string]string{{"@odata.id": macCollection + "/" + strconv.Itoa(page)}},
		}
		if page < len(macs) {
			reply["Members@odata.nextLink"] = link(page + 1)
		}
		writeJSON(w, reply)
	}
}

const macCollection = "/redfish/v1/Systems/1/EthernetInterfaces"

func skipLink(page int) string { return macCollection + "?$skip=" + strconv.Itoa(page-1) }

func TestDiscoverMACs_Pages(t *testing.T) {
	macs := []string{"AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02", "AA:BB:CC:00:00:03"}
	many := make([]string, redfishMaxInterfacePages+1)
	for i := range many {
		many[i] = fmt.Sprintf("AA:BB:CC:00:01:%02X", i)
	}

	// elsewhere is another listener of the same host: a link to it must not
	// carry the account there.
	var strayed atomic.Int32
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		strayed.Add(1)
		writeJSON(w, map[string]any{"Members": []map[string]string{}})
	}))
	defer elsewhere.Close()
	away := elsewhere.URL + macCollection

	tests := []struct {
		name   string
		macs   []string
		link   func(page int) string
		fail   string
		want   []string
		failed string
		cause  any
	}{
		{name: "every page in order", macs: macs, link: skipLink, want: macs},
		{name: "a link relative to its page", macs: macs, link: func(p int) string { return "?$skip=" + strconv.Itoa(p-1) }, want: macs},
		{name: "as many pages as the bound", macs: many[:redfishMaxInterfacePages], link: skipLink, want: many[:redfishMaxInterfacePages]},
		{
			name: "more pages than the bound", macs: many, link: skipLink,
			failed: skipLink(redfishMaxInterfacePages + 1), cause: new(ErrRedfishPaging),
		},
		{
			name: "a page that links to itself", macs: macs, link: func(int) string { return macCollection },
			failed: macCollection, cause: new(ErrRedfishPaging),
		},
		{
			name: "a page that cannot be read", macs: macs, link: func(p int) string { return macCollection + "?$skip=9" + strconv.Itoa(p) },
			failed: macCollection + "?$skip=92", cause: new(ErrRedfishRequest),
		},
		{name: "a member of the last page that cannot be read", macs: macs, link: skipLink, fail: macCollection + "/3", failed: macCollection + "/3", cause: new(ErrRedfishRequest)},
		{name: "a page on another port", macs: macs, link: func(int) string { return away }, failed: away, cause: new(ErrRedfishLink)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			overrides := map[string]http.HandlerFunc{macCollection: interfacePages(tt.macs, tt.link)}
			if tt.fail != "" {
				overrides[tt.fail] = failWith(http.StatusInternalServerError)
			}
			host, port, ts := startTLSMux(t, interceptMux(multiNICRedfishMux(tt.macs), overrides))
			defer ts.Close()

			got, err := DiscoverMACs(context.Background(), &Config{
				Address: host, Port: port, Protocol: ProtocolRedfish, Username: "admin", Password: "pass",
				TLS: tlsProviderTrusting(ts, elsewhere),
			}, newTestLogger())
			if tt.failed != "" {
				read := requireMACRead(t, err, tt.failed)
				if !errors.As(read.Cause, tt.cause) {
					t.Fatalf("cause = %v, want %T", read.Cause, tt.cause)
				}
				if got != nil {
					t.Errorf("MACs = %v beside the error, want none", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("DiscoverMACs: %v", err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("MACs = %v, want %v", got, tt.want)
			}
		})
	}
	if n := strayed.Load(); n != 0 {
		t.Errorf("%d requests left the controller, want none", n)
	}
}

func TestRedfishTransport_LinkPath(t *testing.T) {
	transport := &redfishTransport{baseURL: "https://192.0.2.7:443"}
	for link, want := range map[string]string{
		"/redfish/v1/A?$skip=2":                 "/redfish/v1/A?$skip=2",
		"https://192.0.2.7/redfish/v1/A":        "/redfish/v1/A",
		"https://192.0.2.7:443/redfish/v1/A":    "/redfish/v1/A",
		"":                                      "",
		"//198.51.100.1/redfish/v1/A":           "",
		"http://192.0.2.7:443/redfish/v1/A":     "",
		"https://192.0.2.7:8443/redfish/v1/A":   "",
		"@198.51.100.1/redfish/v1/A":            "/redfish/v1/@198.51.100.1/redfish/v1/A",
		"https://192.0.2.7:443/%zz/redfish/v1/": "",
	} {
		got, err := transport.linkPath("/redfish/v1/Page", link)
		var refused ErrRedfishLink
		if want == "" && !errors.As(err, &refused) {
			t.Errorf("linkPath(%q) = %q, %v; want ErrRedfishLink", link, got, err)
		}
		if want != "" && (err != nil || got != want) {
			t.Errorf("linkPath(%q) = %q, %v; want %q", link, got, err, want)
		}
	}
}

func TestDiscoverMACs_TLSProviderFailure(t *testing.T) {
	t.Run("Redfish reports a failed read with its cause", func(t *testing.T) {
		_, err := DiscoverMACs(context.Background(), &Config{
			Address:  "bmc.example.test",
			Port:     443,
			Protocol: ProtocolRedfish,
			TLS:      &fakeTLSProvider{err: errFakeTrustStoreDown},
		}, newTestLogger())
		if read := requireMACRead(t, err, ""); read.Address != "bmc.example.test" || !errors.Is(err, errFakeTrustStoreDown) {
			t.Fatalf("error = %v, want the trust store failure for bmc.example.test", err)
		}
	})
	t.Run("IPMI fallthrough reports discovery unsupported", func(t *testing.T) {
		stubIPMIOEMHostMACUnsupported(t)
		_, err := DiscoverMACs(context.Background(), &Config{
			Address:  "bmc.example.test",
			Port:     623,
			Protocol: ProtocolIPMI,
			TLS:      &fakeTLSProvider{err: errFakeTrustStoreDown},
		}, newTestLogger())
		var unsupported ErrMACDiscoveryUnsupported
		if !errors.As(err, &unsupported) || unsupported.Protocol != ProtocolIPMI {
			t.Fatalf("error = %v, want ErrMACDiscoveryUnsupported for IPMI", err)
		}
	})
}
