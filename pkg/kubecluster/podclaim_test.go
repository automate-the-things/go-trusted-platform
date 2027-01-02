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

//go:build kubernetes

package kubecluster

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testPodUID     = "0b6f3c1e-51a7-4f0e-9d3c-2a4f8e6b7c10"
	testClaimUID   = "5d2c9a84-7e13-4b6a-8f21-c3d4e5f60718"
	foreignUID     = "e1a2b3c4-d5e6-4f70-8192-a3b4c5d6e7f8"
	testShare      = "pvc-" + testClaimUID
	foreignShare   = "pvc-" + foreignUID
	podPath        = "/api/v1/namespaces/shop/pods/web-0"
	claimPath      = "/api/v1/namespaces/shop/persistentvolumeclaims/data"
	volumePath     = "/api/v1/persistentvolumes/" + testShare
	testVolumeName = testShare
)

type object = map[string]any

// cluster is the API server a test runs against: the three objects, each in
// the upstream v1 form, and what was asked of it.
type cluster struct {
	pod, claim, volume object

	// intercept, when set, may answer a request itself; it then returns true.
	intercept func(http.ResponseWriter, *http.Request) bool

	mu    sync.Mutex
	asked []string
}

// newCluster is the good case: the pod web-0 on node-a names the claim data,
// which is bound to the volume of its own share.
func newCluster() *cluster {
	return &cluster{
		pod: object{
			"apiVersion": "v1", "kind": "Pod",
			"metadata": object{"name": "web-0", "namespace": "shop", "uid": testPodUID},
			"spec": object{
				"nodeName":           "node-a",
				"serviceAccountName": "web",
				"securityContext":    object{"fsGroup": 2000},
				"volumes": []any{
					object{"name": "config", "configMap": object{"name": "web"}},
					object{"name": "data", "persistentVolumeClaim": object{"claimName": "data"}},
				},
			},
			"status": object{"phase": "Pending"},
		},
		claim: object{
			"apiVersion": "v1", "kind": "PersistentVolumeClaim",
			"metadata": object{"name": "data", "namespace": "shop", "uid": testClaimUID},
			"spec": object{
				"accessModes": []any{"ReadWriteMany"},
				"volumeName":  testVolumeName,
			},
			"status": object{"phase": "Bound", "accessModes": []any{"ReadWriteMany"}},
		},
		volume: object{
			"apiVersion": "v1", "kind": "PersistentVolume",
			"metadata": object{"name": testVolumeName, "uid": "91c0d2e3-f4a5-4b6c-8d7e-8f9a0b1c2d3e"},
			"spec": object{
				"accessModes": []any{"ReadWriteMany"},
				"csi": object{
					"driver":       "csi.trusted-platform.automatethethings.com",
					"volumeHandle": "share:" + testShare,
				},
				"claimRef": object{
					"kind": "PersistentVolumeClaim", "namespace": "shop", "name": "data", "uid": testClaimUID,
				},
			},
			"status": object{"phase": "Bound"},
		},
	}
}

// set puts value at the path in the object; a nil value removes the field.
func set(o object, value any, path ...string) {
	for _, key := range path[:len(path)-1] {
		o = o[key].(object)
	}
	last := path[len(path)-1]
	if value == nil {
		delete(o, last)
		return
	}
	o[last] = value
}

func (c *cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.asked = append(c.asked, r.Method+" "+r.URL.EscapedPath())
	c.mu.Unlock()

	if c.intercept != nil && c.intercept(w, r) {
		return
	}
	var answer object
	switch r.URL.Path {
	case podPath:
		answer = c.pod
	case claimPath:
		answer = c.claim
	case volumePath:
		answer = c.volume
	}
	w.Header().Set("Content-Type", "application/json")
	if answer == nil {
		w.WriteHeader(http.StatusNotFound)
		answer = object{"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404}
	}
	_ = json.NewEncoder(w).Encode(answer)
}

func (c *cluster) requests() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.asked...)
}

// testPKI is the cluster's CA with a certificate for the API server and one
// for the reader.
type testPKI struct {
	roots          *x509.CertPool
	server, reader tls.Certificate
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	issue := func(serial int64, name string, usage x509.ExtKeyUsage) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		}, ca, key.Public(), caKey)
		require.NoError(t, err)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return testPKI{
		roots:  roots,
		server: issue(2, "kube-apiserver", x509.ExtKeyUsageServerAuth),
		reader: issue(3, "claim-reader", x509.ExtKeyUsageClientAuth),
	}
}

// serve starts the API server, which takes only clients with a certificate of
// the cluster's CA, and returns how the platform reaches it.
func (c *cluster) serve(t *testing.T) APIServer {
	t.Helper()
	pki := newTestPKI(t)
	server := httptest.NewUnstartedServer(c)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.server},
		ClientCAs:    pki.roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return APIServer{
		URL: server.URL,
		TLS: &tls.Config{
			RootCAs: pki.roots, Certificates: []tls.Certificate{pki.reader}, MinVersion: tls.VersionTLS13,
		},
	}
}

func goodRef() PodRef {
	return PodRef{Node: "node-a", Namespace: "shop", Name: "web-0", UID: testPodUID, Share: testShare}
}

func (c *cluster) read(t *testing.T, ref PodRef) (*Entitlement, error) {
	t.Helper()
	return ReadEntitlement(context.Background(), c.serve(t), ref)
}

// requireRefused checks that the answer is the refusal E and no entitlement.
func requireRefused[E error](t *testing.T, got *Entitlement, err error) E {
	t.Helper()
	var refusal E
	require.ErrorAs(t, err, &refusal)
	require.Nil(t, got)
	assert.NotEmpty(t, err.Error())
	return refusal
}

func TestReadEntitlement_PodOfTheClaim(t *testing.T) {
	for _, phase := range []string{"Pending", "Running"} {
		t.Run(phase, func(t *testing.T) {
			c := newCluster()
			set(c.pod, phase, "status", "phase")

			got, err := c.read(t, goodRef())
			require.NoError(t, err)
			group := int64(2000)
			assert.Equal(t, &Entitlement{
				Share: testShare, Namespace: "shop", Pod: "web-0", PodUID: testPodUID,
				Claim: "data", ServiceAccount: "web", Access: ShareAccessWrite, Group: &group,
			}, got)
			assert.Equal(t, []string{"GET " + podPath, "GET " + claimPath, "GET " + volumePath}, c.requests())
		})
	}

	t.Run("claim of the share is the second one the pod names", func(t *testing.T) {
		c := newCluster()
		volumes := c.pod["spec"].(object)["volumes"].([]any)
		set(c.pod, append([]any{
			object{"name": "logs", "persistentVolumeClaim": object{"claimName": "logs"}},
		}, volumes...), "spec", "volumes")
		c.intercept = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/logs") {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			other := newCluster().claim
			set(other, "logs", "metadata", "name")
			set(other, foreignUID, "metadata", "uid")
			_ = json.NewEncoder(w).Encode(other)
			return true
		}
		got, err := c.read(t, goodRef())
		require.NoError(t, err)
		assert.Equal(t, "data", got.Claim)
	})
}

func TestReadEntitlement_OtherPodUIDRefused(t *testing.T) {
	c := newCluster()
	set(c.pod, foreignUID, "metadata", "uid")

	got, err := c.read(t, goodRef())
	refusal := requireRefused[*PodUIDMismatchError](t, got, err)
	assert.Equal(t, PodUIDMismatchError{Namespace: "shop", Pod: "web-0", Asked: testPodUID, Have: foreignUID}, *refusal)
}

func TestReadEntitlement_PodOnAnotherNodeRefused(t *testing.T) {
	c := newCluster()
	set(c.pod, "node-b", "spec", "nodeName")

	got, err := c.read(t, goodRef())
	refusal := requireRefused[*PodOnOtherNodeError](t, got, err)
	assert.Equal(t, PodOnOtherNodeError{Namespace: "shop", Pod: "web-0", Asked: "node-a", Have: "node-b"}, *refusal)
}

func TestReadEntitlement_EndedPodRefused(t *testing.T) {
	for _, phase := range []string{"Succeeded", "Failed"} {
		t.Run(phase, func(t *testing.T) {
			c := newCluster()
			set(c.pod, phase, "status", "phase")

			got, err := c.read(t, goodRef())
			refusal := requireRefused[*PodEndedError](t, got, err)
			assert.Equal(t, phase, refusal.Phase)
		})
	}
}

func TestReadEntitlement_PodDoesNotNameTheClaim(t *testing.T) {
	tests := map[string]any{
		"no volumes":       nil,
		"no claim":         []any{object{"name": "data", "emptyDir": object{}}},
		"ephemeral volume": []any{object{"name": "data", "ephemeral": object{"volumeClaimTemplate": object{}}}},
	}
	for name, volumes := range tests {
		t.Run(name, func(t *testing.T) {
			c := newCluster()
			set(c.pod, volumes, "spec", "volumes")

			got, err := c.read(t, goodRef())
			refusal := requireRefused[*PodNamesNoClaimError](t, got, err)
			assert.Equal(t, PodNamesNoClaimError{Namespace: "shop", Pod: "web-0"}, *refusal)
			assert.Equal(t, []string{"GET " + podPath}, c.requests())
		})
	}
}

func TestReadEntitlement_ShareOfAnotherClaimRefused(t *testing.T) {
	c := newCluster()
	set(c.claim, foreignUID, "metadata", "uid")

	got, err := c.read(t, goodRef())
	refusal := requireRefused[*ShareOfOtherClaimError](t, got, err)
	assert.Equal(t, ShareOfOtherClaimError{Namespace: "shop", Pod: "web-0", Share: testShare}, *refusal)
}

func TestReadEntitlement_VolumeObjectNamesAForeignShare(t *testing.T) {
	t.Run("the claim's own share is asked", func(t *testing.T) {
		c := newCluster()
		set(c.volume, "share:"+foreignShare, "spec", "csi", "volumeHandle")

		got, err := c.read(t, goodRef())
		refusal := requireRefused[*VolumeMismatchError](t, got, err)
		assert.Equal(t, "spec.csi.volumeHandle", refusal.Field)
		assert.Equal(t, testVolumeName, refusal.Volume)
	})
	t.Run("the foreign share is asked", func(t *testing.T) {
		c := newCluster()
		set(c.volume, "share:"+foreignShare, "spec", "csi", "volumeHandle")
		ref := goodRef()
		ref.Share = foreignShare

		got, err := c.read(t, ref)
		requireRefused[*ShareOfOtherClaimError](t, got, err)
	})

	others := []struct {
		field string
		value any
	}{
		{"spec.csi.volumeHandle", testShare}, // the ID of a volume, not of a share
		{"spec.csi.driver", "csi.example.com"},
		{"spec.claimRef.uid", foreignUID},
		{"spec.claimRef.name", "logs"},
		{"spec.claimRef.namespace", "bank"},
	}
	for _, tt := range others {
		t.Run(tt.field, func(t *testing.T) {
			c := newCluster()
			set(c.volume, tt.value, strings.Split(tt.field, ".")...)

			got, err := c.read(t, goodRef())
			refusal := requireRefused[*VolumeMismatchError](t, got, err)
			assert.Equal(t, tt.field, refusal.Field)
		})
	}
}

func TestReadEntitlement_AccessFollowsTheClaimModes(t *testing.T) {
	tests := []struct {
		name  string
		modes []any
		want  ShareAccess // empty: refused
	}{
		{"many writers", []any{"ReadWriteMany"}, ShareAccessWrite},
		{"one node", []any{"ReadWriteOnce"}, ShareAccessWrite},
		{"one pod", []any{"ReadWriteOncePod"}, ShareAccessWrite},
		{"readers only", []any{"ReadOnlyMany"}, ShareAccessRead},
		{"readers and writers", []any{"ReadOnlyMany", "ReadWriteMany"}, ShareAccessWrite},
		{"none", []any{}, ""},
		{"unknown", []any{"ReadWriteSometimes"}, ""},
		{"unknown beside a known one", []any{"ReadWriteMany", "ReadWriteSometimes"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCluster()
			set(c.claim, tt.modes, "spec", "accessModes")

			got, err := c.read(t, goodRef())
			if tt.want == "" {
				refusal := requireRefused[*IncompleteObjectError](t, got, err)
				assert.Equal(t, "spec.accessModes", refusal.Field)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.Access)
		})
	}
}

func TestReadEntitlement_ServiceAccountIsTheAPIServers(t *testing.T) {
	c := newCluster()
	set(c.pod, "billing", "spec", "serviceAccountName")
	got, err := c.read(t, goodRef())
	require.NoError(t, err)
	assert.Equal(t, "billing", got.ServiceAccount)
	assert.Equal(t, "shop", got.Namespace)

	for name, value := range map[string]any{"absent": nil, "not a name": "web/../admin"} {
		t.Run(name, func(t *testing.T) {
			c := newCluster()
			set(c.pod, value, "spec", "serviceAccountName")
			got, err := c.read(t, goodRef())
			refusal := requireRefused[*IncompleteObjectError](t, got, err)
			assert.Equal(t, "spec.serviceAccountName", refusal.Field)
		})
	}
}

func TestReadEntitlement_GroupIsThePodsFSGroup(t *testing.T) {
	for _, group := range []int64{0, 3000, 2147483647} {
		c := newCluster()
		set(c.pod, group, "spec", "securityContext", "fsGroup")
		got, err := c.read(t, goodRef())
		require.NoError(t, err)
		require.NotNil(t, got.Group)
		assert.Equal(t, group, *got.Group)
	}
	for _, group := range []int64{-1, 2147483648} {
		c := newCluster()
		set(c.pod, group, "spec", "securityContext", "fsGroup")
		got, err := c.read(t, goodRef())
		refusal := requireRefused[*IncompleteObjectError](t, got, err)
		assert.Equal(t, "spec.securityContext.fsGroup", refusal.Field)
	}
}

func TestReadEntitlement_NoFSGroupIsNoGroup(t *testing.T) {
	c := newCluster()
	set(c.pod, nil, "spec", "securityContext", "fsGroup")

	got, err := c.read(t, goodRef())
	require.NoError(t, err)
	assert.Nil(t, got.Group)
}

func TestReadEntitlement_APIServerUnreachableRefuses(t *testing.T) {
	t.Run("nothing listens", func(t *testing.T) {
		api := newCluster().serve(t)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		api.URL = "https://" + listener.Addr().String()
		require.NoError(t, listener.Close())

		got, err := ReadEntitlement(context.Background(), api, goodRef())
		requireRefused[*APIServerUnreachableError](t, got, err)
	})
	t.Run("server of another CA", func(t *testing.T) {
		c := newCluster()
		api := c.serve(t)
		api.TLS.RootCAs = newTestPKI(t).roots

		got, err := ReadEntitlement(context.Background(), api, goodRef())
		requireRefused[*APIServerUnreachableError](t, got, err)
		assert.Empty(t, c.requests())
	})
	t.Run("no answer in time", func(t *testing.T) {
		c := newCluster()
		c.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
			<-r.Context().Done()
			// A return would send an empty answer with status 200, which the
			// client can still read while it closes its TLS connection.
			panic(http.ErrAbortHandler)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		got, err := ReadEntitlement(ctx, c.serve(t), goodRef())
		requireRefused[*APIServerUnreachableError](t, got, err)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	})
	t.Run("connection lost at each object", func(t *testing.T) {
		for _, path := range []string{podPath, claimPath, volumePath} {
			c := newCluster()
			c.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path == path {
					panic(http.ErrAbortHandler)
				}
				return false
			}
			got, err := c.read(t, goodRef())
			requireRefused[*APIServerUnreachableError](t, got, err)
		}
	})
}

// TestReadEntitlement_MissingFieldRefused takes one field at a time out of the
// good case.
func TestReadEntitlement_MissingFieldRefused(t *testing.T) {
	fields := map[string][]string{
		"Pod": {
			"apiVersion", "kind", "metadata.name", "metadata.namespace", "metadata.uid",
			"spec.nodeName", "spec.serviceAccountName", "status.phase",
		},
		"PersistentVolumeClaim": {
			"apiVersion", "kind", "metadata.name", "metadata.namespace", "metadata.uid",
			"spec.accessModes", "spec.volumeName", "status.phase",
		},
		"PersistentVolume": {
			"apiVersion", "kind", "metadata.name", "spec.csi", "spec.claimRef", "status.phase",
		},
	}
	for kind, paths := range fields {
		for _, path := range paths {
			t.Run(kind+" "+path, func(t *testing.T) {
				c := newCluster()
				o := map[string]object{"Pod": c.pod, "PersistentVolumeClaim": c.claim, "PersistentVolume": c.volume}[kind]
				set(o, nil, strings.Split(path, ".")...)

				got, err := c.read(t, goodRef())
				refusal := requireRefused[*IncompleteObjectError](t, got, err)
				assert.Equal(t, kind, refusal.Kind)
				assert.Equal(t, path, refusal.Field)
			})
		}
	}
}

// TestReadEntitlement_UnsettledObjectRefused has objects that are complete but
// in no state that the platform may act on.
func TestReadEntitlement_UnsettledObjectRefused(t *testing.T) {
	tests := []struct {
		name string
		edit func(*cluster)
		kind string
	}{
		{"pod of unknown phase", func(c *cluster) { set(c.pod, "Unknown", "status", "phase") }, "Pod"},
		{"claim not bound", func(c *cluster) { set(c.claim, "Lost", "status", "phase") }, "PersistentVolumeClaim"},
		{"volume released", func(c *cluster) { set(c.volume, "Released", "status", "phase") }, "PersistentVolume"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCluster()
			tt.edit(c)
			got, err := c.read(t, goodRef())
			refusal := requireRefused[*IncompleteObjectError](t, got, err)
			assert.Equal(t, tt.kind, refusal.Kind)
			assert.Equal(t, "status.phase", refusal.Field)
		})
	}
}

func TestReadEntitlement_InvalidRefRefusedBeforeACall(t *testing.T) {
	tests := []struct {
		field string
		edit  func(*PodRef)
	}{
		{"Node", func(r *PodRef) { r.Node = "" }},
		{"Node", func(r *PodRef) { r.Node = "Node A" }},
		{"Namespace", func(r *PodRef) { r.Namespace = "" }},
		{"Namespace", func(r *PodRef) { r.Namespace = "shop/pods" }},
		{"Namespace", func(r *PodRef) { r.Namespace = "shop.eu" }},
		{"Name", func(r *PodRef) { r.Name = "" }},
		{"Name", func(r *PodRef) { r.Name = "../secrets/web" }},
		{"Name", func(r *PodRef) { r.Name = "web-0?watch=1" }},
		{"Name", func(r *PodRef) { r.Name = "web..0" }},
		{"Name", func(r *PodRef) { r.Name = strings.Repeat("a", 254) }},
		{"UID", func(r *PodRef) { r.UID = "" }},
		{"Share", func(r *PodRef) { r.Share = "" }},
		{"Share", func(r *PodRef) { r.Share = "pvc-" }},
		{"Share", func(r *PodRef) { r.Share = "share:" + testShare }},
		{"Share", func(r *PodRef) { r.Share = "csi-" + testClaimUID }},
		{"Share", func(r *PodRef) { r.Share = strings.ToUpper(testShare) }},
	}
	c := newCluster()
	api := c.serve(t)
	for _, tt := range tests {
		ref := goodRef()
		tt.edit(&ref)
		got, err := ReadEntitlement(context.Background(), api, ref)
		refusal := requireRefused[*InvalidPodRefError](t, got, err)
		assert.Equal(t, tt.field, refusal.Field, "%+v", ref)
	}
	assert.Empty(t, c.requests())
}

func TestReadEntitlement_AnswerThatIsNoObjectRefused(t *testing.T) {
	good, err := json.Marshal(newCluster().pod)
	require.NoError(t, err)
	tests := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{"not found", http.StatusNotFound, "application/json", string(good)},
		{"forbidden", http.StatusForbidden, "application/json", string(good)},
		{"server error", http.StatusInternalServerError, "application/json", string(good)},
		{"redirect", http.StatusFound, "application/json", string(good)},
		{"empty", http.StatusOK, "application/json", ""},
		{"cut short", http.StatusOK, "application/json", string(good[:len(good)-1])},
		{"two objects", http.StatusOK, "application/json", string(good) + string(good)},
		{"no JSON", http.StatusOK, "text/html", string(good)},
		{"too large", http.StatusOK, "application/json", string(good) + strings.Repeat(" ", maxAnswerBytes)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCluster()
			c.intercept = func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != podPath {
					return false
				}
				w.Header().Set("Content-Type", tt.contentType)
				w.Header().Set("Location", claimPath)
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
				return true
			}
			got, err := c.read(t, goodRef())
			refusal := requireRefused[*APIServerAnswerError](t, got, err)
			assert.Equal(t, tt.status, refusal.Status)
			assert.Equal(t, "Pod", refusal.Kind)
			assert.Equal(t, []string{"GET " + podPath}, c.requests())
		})
	}
}

func TestReadEntitlement_InvalidAPIServerRefused(t *testing.T) {
	tests := []struct {
		field string
		edit  func(*APIServer)
	}{
		{"URL", func(a *APIServer) { a.URL = "" }},
		{"URL", func(a *APIServer) { a.URL = strings.Replace(a.URL, "https:", "http:", 1) }},
		{"URL", func(a *APIServer) { a.URL += "/proxy" }},
		{"URL", func(a *APIServer) { a.URL += "?x=1" }},
		{"TLS", func(a *APIServer) { a.TLS = nil }},
		{"TLS.InsecureSkipVerify", func(a *APIServer) { a.TLS.InsecureSkipVerify = !a.TLS.InsecureSkipVerify }},
		{"TLS.RootCAs", func(a *APIServer) { a.TLS.RootCAs = nil }},
		{"TLS.Certificates", func(a *APIServer) { a.TLS.Certificates = nil }},
	}
	for _, tt := range tests {
		c := newCluster()
		api := c.serve(t)
		tt.edit(&api)
		got, err := ReadEntitlement(context.Background(), api, goodRef())
		refusal := requireRefused[*InvalidAPIServerError](t, got, err)
		assert.Equal(t, tt.field, refusal.Field)
		assert.Empty(t, c.requests())
	}
}
