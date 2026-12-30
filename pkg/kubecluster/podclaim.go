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
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	// csiDriverName is the name of the platform's storage driver.
	csiDriverName = "csi.trusted-platform.automatethethings.com"

	// shareVolumeIDPrefix starts the volume ID of a share; the share's name
	// follows it. The ID of a block volume does not have it.
	shareVolumeIDPrefix = "share:"

	// claimShareNamePrefix starts the name of a share that was made for a
	// claim; the claim's UID follows it.
	claimShareNamePrefix = "pvc-"

	// readTimeout bounds all the calls of one ReadEntitlement together.
	readTimeout = 10 * time.Second

	// maxAnswerBytes bounds one answer of the API server. An object in etcd is
	// at most 1.5 MiB; its JSON form is somewhat larger.
	maxAnswerBytes = 4 << 20

	// maxSubdomain is the longest RFC 1123 subdomain.
	maxSubdomain = 253
)

// claimUID is a UID as the API server makes it for a claim.
var claimUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// APIServer is how the platform reaches the API server of one cluster.
type APIServer struct {
	// URL is the server's root, "https://<host>[:<port>]".
	URL string
	// TLS holds the cluster's own CA (RootCAs) and the client certificate the
	// platform reads with. Both must be set. TLS 1.3 is always demanded.
	TLS *tls.Config
}

// PodRef is what a node says of a pod that asks for a share. Nothing in it is
// taken on trust: it only says which objects to read and what they must hold.
type PodRef struct {
	// Node is the declared name of the node that asks, from its identity.
	Node string
	// Namespace, Name and UID are the pod's.
	Namespace string
	Name      string
	UID       string
	// Share is the name of the share, "pvc-<UID of the claim>".
	Share string
}

// ShareAccess is what a pod may do with the files of a share.
type ShareAccess string

// The accesses to a share.
const (
	ShareAccessRead  ShareAccess = "read"
	ShareAccessWrite ShareAccess = "write"
)

// Entitlement is a pod's right to use the share of its claim. Every field is
// from the API server's answers.
type Entitlement struct {
	Share     string
	Namespace string
	Pod       string
	PodUID    string
	// Claim is the name of the claim the share was made for.
	Claim string
	// ServiceAccount is the pod's; with Namespace it is the service identity
	// that the share is granted to.
	ServiceAccount string
	Access         ShareAccess
	// Group is the fsGroup the pod declares; nil when it declares none.
	Group *int64
}

// The parts of the upstream v1 objects that the decision rests on.
type (
	objectHead struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			UID       string `json:"uid"`
		} `json:"metadata"`
	}

	objectStatus struct {
		Phase string `json:"phase"`
	}

	podObject struct {
		objectHead
		Spec struct {
			NodeName           string `json:"nodeName"`
			ServiceAccountName string `json:"serviceAccountName"`
			SecurityContext    struct {
				FSGroup *int64 `json:"fsGroup"`
			} `json:"securityContext"`
			Volumes []struct {
				PersistentVolumeClaim *struct {
					ClaimName string `json:"claimName"`
				} `json:"persistentVolumeClaim"`
			} `json:"volumes"`
		} `json:"spec"`
		Status objectStatus `json:"status"`
	}

	claimObject struct {
		objectHead
		Spec struct {
			AccessModes []string `json:"accessModes"`
			VolumeName  string   `json:"volumeName"`
		} `json:"spec"`
		Status objectStatus `json:"status"`
	}

	volumeObject struct {
		objectHead
		Spec struct {
			CSI *struct {
				Driver       string `json:"driver"`
				VolumeHandle string `json:"volumeHandle"`
			} `json:"csi"`
			ClaimRef *struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
				UID       string `json:"uid"`
			} `json:"claimRef"`
		} `json:"spec"`
		Status objectStatus `json:"status"`
	}
)

// ReadEntitlement reads the pod, its claim and the claim's volume from the
// cluster's API server and decides whether the pod may use the share. It writes
// nothing.
//
// The pod must be the one of that UID, on that node and not ended; it must name
// a claim of its own namespace whose UID is in the share's name; and that claim
// must be bound to a volume of the platform's driver for this very share. All
// else is an error, also an answer that does not come or is not complete, and
// then there is no Entitlement. Each refusal has a type of its own.
func ReadEntitlement(ctx context.Context, api APIServer, ref PodRef) (*Entitlement, error) {
	if err := ref.validate(); err != nil {
		return nil, err
	}
	reader, err := newObjectReader(api)
	if err != nil {
		return nil, err
	}
	defer reader.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	pod, err := reader.pod(ctx, ref)
	if err != nil {
		return nil, err
	}
	claim, err := reader.claimOfShare(ctx, pod, ref.Share)
	if err != nil {
		return nil, err
	}
	if err := reader.checkVolume(ctx, claim, ref.Share); err != nil {
		return nil, err
	}
	access, err := claim.access()
	if err != nil {
		return nil, err
	}
	return &Entitlement{
		Share:          ref.Share,
		Namespace:      pod.Metadata.Namespace,
		Pod:            pod.Metadata.Name,
		PodUID:         pod.Metadata.UID,
		Claim:          claim.Metadata.Name,
		ServiceAccount: pod.Spec.ServiceAccountName,
		Access:         access,
		Group:          pod.Spec.SecurityContext.FSGroup,
	}, nil
}

func (r PodRef) validate() error {
	const subdomain = "must be a DNS subdomain of at most 253 characters"
	switch {
	case !isSubdomain(r.Node):
		return &InvalidPodRefError{Field: "Node", Reason: subdomain}
	case !dnsLabel.MatchString(r.Namespace):
		return &InvalidPodRefError{Field: "Namespace", Reason: "must be a DNS label"}
	case !isSubdomain(r.Name):
		return &InvalidPodRefError{Field: "Name", Reason: subdomain}
	case r.UID == "":
		return &InvalidPodRefError{Field: "UID", Reason: "must not be empty"}
	}
	uid, found := strings.CutPrefix(r.Share, claimShareNamePrefix)
	if !found || !claimUID.MatchString(uid) {
		return &InvalidPodRefError{Field: "Share", Reason: "must be pvc-<UID of a claim>"}
	}
	return nil
}

// isSubdomain reports whether s is an RFC 1123 subdomain, the form of the names
// of nodes, pods, claims, volumes and service accounts.
func isSubdomain(s string) bool {
	if len(s) > maxSubdomain {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !subdomainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// subdomainLabel is one part of an RFC 1123 subdomain. Kubernetes bounds the
// length of the whole name only, not of each part.
var subdomainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// objectReader gets single objects from an API server.
type objectReader struct {
	root   string
	client *http.Client
}

func newObjectReader(api APIServer) (*objectReader, error) {
	root, err := url.Parse(api.URL)
	if err != nil || root.Scheme != "https" || root.Host == "" ||
		strings.TrimSuffix(api.URL, "/") != "https://"+root.Host {
		return nil, &InvalidAPIServerError{Field: "URL", Reason: "must be https://<host>[:<port>]"}
	}
	switch {
	case api.TLS == nil:
		return nil, &InvalidAPIServerError{Field: "TLS", Reason: "must be set"}
	case api.TLS.InsecureSkipVerify:
		return nil, &InvalidAPIServerError{Field: "TLS.InsecureSkipVerify", Reason: "must not be set"}
	case api.TLS.RootCAs == nil:
		return nil, &InvalidAPIServerError{Field: "TLS.RootCAs", Reason: "must hold the cluster's own CA"}
	case len(api.TLS.Certificates) == 0 && api.TLS.GetClientCertificate == nil:
		return nil, &InvalidAPIServerError{Field: "TLS.Certificates", Reason: "must hold the reader's certificate"}
	}
	config := api.TLS.Clone()
	config.MinVersion = tls.VersionTLS13
	return &objectReader{
		root: "https://" + root.Host,
		client: &http.Client{
			// No proxy: the connection goes to the API server itself.
			Transport: &http.Transport{TLSClientConfig: config},
			// A redirect is an answer without an object.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// get reads the object at the path elements under /api/v1 into the value.
func (r *objectReader) get(ctx context.Context, kind, name string, into any, path ...string) error {
	target := r.root + "/api/v1"
	for _, element := range path {
		target += "/" + url.PathEscape(element)
	}
	unreachable := func(err error) error {
		return &APIServerUnreachableError{Kind: kind, Name: name, Err: err}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return unreachable(err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := r.client.Do(request)
	if err != nil {
		return unreachable(err)
	}
	defer func() { _ = response.Body.Close() }()

	refuse := func(reason string) error {
		return &APIServerAnswerError{Kind: kind, Name: name, Status: response.StatusCode, Reason: reason}
	}
	if response.StatusCode != http.StatusOK {
		return refuse("no object")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return refuse("the answer is not JSON")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err != nil {
		return unreachable(err)
	}
	if len(body) > maxAnswerBytes {
		return refuse(fmt.Sprintf("the answer is larger than %d bytes", maxAnswerBytes))
	}
	if err := json.Unmarshal(body, into); err != nil {
		return refuse("the answer is not one whole object: " + err.Error())
	}
	return nil
}

// checkHead checks that the answer is the object that was asked for.
func (h *objectHead) checkHead(kind, namespace, name string) error {
	field := ""
	switch {
	case h.APIVersion != "v1":
		field = "apiVersion"
	case h.Kind != kind:
		field = "kind"
	case h.Metadata.Name != name:
		field = "metadata.name"
	case h.Metadata.Namespace != namespace:
		field = "metadata.namespace"
	case h.Metadata.UID == "":
		field = "metadata.uid"
	default:
		return nil
	}
	return &IncompleteObjectError{Kind: kind, Name: name, Field: field}
}

// pod reads the pod and checks that it is the one asked for, on the node that
// asks, and not ended.
func (r *objectReader) pod(ctx context.Context, ref PodRef) (*podObject, error) {
	const kind = "Pod"
	pod := &podObject{}
	if err := r.get(ctx, kind, ref.Name, pod, "namespaces", ref.Namespace, "pods", ref.Name); err != nil {
		return nil, err
	}
	if err := pod.checkHead(kind, ref.Namespace, ref.Name); err != nil {
		return nil, err
	}
	incomplete := func(field string) error {
		return &IncompleteObjectError{Kind: kind, Name: ref.Name, Field: field}
	}
	if pod.Metadata.UID != ref.UID {
		return nil, &PodUIDMismatchError{
			Namespace: ref.Namespace, Pod: ref.Name, Asked: ref.UID, Have: pod.Metadata.UID,
		}
	}
	if pod.Spec.NodeName == "" {
		return nil, incomplete("spec.nodeName")
	}
	if pod.Spec.NodeName != ref.Node {
		return nil, &PodOnOtherNodeError{
			Namespace: ref.Namespace, Pod: ref.Name, Asked: ref.Node, Have: pod.Spec.NodeName,
		}
	}
	switch pod.Status.Phase {
	case "Pending", "Running":
	case "Succeeded", "Failed":
		return nil, &PodEndedError{Namespace: ref.Namespace, Pod: ref.Name, Phase: pod.Status.Phase}
	default:
		return nil, incomplete("status.phase")
	}
	if group := pod.Spec.SecurityContext.FSGroup; group != nil && (*group < 0 || *group > math.MaxInt32) {
		return nil, incomplete("spec.securityContext.fsGroup")
	}
	if !isSubdomain(pod.Spec.ServiceAccountName) {
		return nil, incomplete("spec.serviceAccountName")
	}
	return pod, nil
}

// claimOfShare finds, among the claims the pod names, the bound one whose UID
// is in the share's name.
func (r *objectReader) claimOfShare(ctx context.Context, pod *podObject, share string) (*claimObject, error) {
	const kind = "PersistentVolumeClaim"
	namespace := pod.Metadata.Namespace
	named := false
	for _, volume := range pod.Spec.Volumes {
		if volume.PersistentVolumeClaim == nil {
			continue
		}
		named = true
		name := volume.PersistentVolumeClaim.ClaimName
		if !isSubdomain(name) {
			return nil, &IncompleteObjectError{
				Kind: "Pod", Name: pod.Metadata.Name, Field: "spec.volumes.persistentVolumeClaim.claimName",
			}
		}
		claim := &claimObject{}
		if err := r.get(ctx, kind, name, claim, "namespaces", namespace, "persistentvolumeclaims", name); err != nil {
			return nil, err
		}
		if err := claim.checkHead(kind, namespace, name); err != nil {
			return nil, err
		}
		if claimShareNamePrefix+claim.Metadata.UID != share {
			continue
		}
		if claim.Status.Phase != "Bound" {
			return nil, &IncompleteObjectError{Kind: kind, Name: name, Field: "status.phase"}
		}
		if !isSubdomain(claim.Spec.VolumeName) {
			return nil, &IncompleteObjectError{Kind: kind, Name: name, Field: "spec.volumeName"}
		}
		return claim, nil
	}
	if !named {
		return nil, &PodNamesNoClaimError{Namespace: namespace, Pod: pod.Metadata.Name}
	}
	return nil, &ShareOfOtherClaimError{Namespace: namespace, Pod: pod.Metadata.Name, Share: share}
}

// checkVolume checks that the claim's volume is the share's, of the platform's
// driver, and is bound to that same claim.
func (r *objectReader) checkVolume(ctx context.Context, claim *claimObject, share string) error {
	const kind = "PersistentVolume"
	name := claim.Spec.VolumeName
	volume := &volumeObject{}
	if err := r.get(ctx, kind, name, volume, "persistentvolumes", name); err != nil {
		return err
	}
	if err := volume.checkHead(kind, "", name); err != nil {
		return err
	}
	field := ""
	switch {
	case volume.Spec.CSI == nil:
		field = "spec.csi"
	case volume.Spec.ClaimRef == nil:
		field = "spec.claimRef"
	case volume.Status.Phase != "Bound":
		field = "status.phase"
	}
	if field != "" {
		return &IncompleteObjectError{Kind: kind, Name: name, Field: field}
	}
	for _, check := range []struct{ field, have, want string }{
		{"spec.csi.driver", volume.Spec.CSI.Driver, csiDriverName},
		{"spec.csi.volumeHandle", volume.Spec.CSI.VolumeHandle, shareVolumeIDPrefix + share},
		{"spec.claimRef.namespace", volume.Spec.ClaimRef.Namespace, claim.Metadata.Namespace},
		{"spec.claimRef.name", volume.Spec.ClaimRef.Name, claim.Metadata.Name},
		{"spec.claimRef.uid", volume.Spec.ClaimRef.UID, claim.Metadata.UID},
	} {
		if check.have != check.want {
			return &VolumeMismatchError{Volume: name, Field: check.field, Have: check.have, Want: check.want}
		}
	}
	return nil
}

// access is write when the claim has a writing mode and read when it has
// ReadOnlyMany only. A claim without a mode, or with one that is not known, has
// no access.
func (c *claimObject) access() (ShareAccess, error) {
	unusable := &IncompleteObjectError{
		Kind: "PersistentVolumeClaim", Name: c.Metadata.Name, Field: "spec.accessModes",
	}
	if len(c.Spec.AccessModes) == 0 {
		return "", unusable
	}
	access := ShareAccessRead
	for _, mode := range c.Spec.AccessModes {
		switch mode {
		case "ReadWriteOnce", "ReadWriteMany", "ReadWriteOncePod":
			access = ShareAccessWrite
		case "ReadOnlyMany":
		default:
			return "", unusable
		}
	}
	return access, nil
}
