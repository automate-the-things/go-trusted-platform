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

import "fmt"

// TooFewControlNodesError refuses a cluster of a tenant that has fewer control
// nodes than a control plane needs. CheckControlNodes returns it.
type TooFewControlNodesError struct {
	Tenant string
	Have   int
	Need   int
}

func (e *TooFewControlNodesError) Error() string {
	return fmt.Sprintf("tenant %q has %d control nodes; a Kubernetes cluster needs at least %d",
		e.Tenant, e.Have, e.Need)
}

// InvalidSpecError names the field of a Spec that is not valid, and why.
type InvalidSpecError struct {
	Field  string
	Reason string
}

func (e *InvalidSpecError) Error() string {
	return fmt.Sprintf("invalid Kubernetes cluster spec: %s: %s", e.Field, e.Reason)
}

// The errors below are the refusals of ReadEntitlement. Each one means that the
// pod gets nothing.

// InvalidPodRefError names the field of a PodRef that has no valid form. No
// call was made.
type InvalidPodRefError struct {
	Field  string
	Reason string
}

func (e *InvalidPodRefError) Error() string {
	return fmt.Sprintf("invalid pod reference: %s: %s", e.Field, e.Reason)
}

// InvalidAPIServerError names the field of an APIServer that is missing or not
// safe to use. No call was made.
type InvalidAPIServerError struct {
	Field  string
	Reason string
}

func (e *InvalidAPIServerError) Error() string {
	return fmt.Sprintf("invalid Kubernetes API server: %s: %s", e.Field, e.Reason)
}

// APIServerUnreachableError reports an API server that gave no whole answer:
// no connection, no trusted handshake, or no answer in time.
type APIServerUnreachableError struct {
	Kind string
	Name string
	Err  error
}

func (e *APIServerUnreachableError) Error() string {
	return fmt.Sprintf("read %s %q: the Kubernetes API server cannot be reached: %v", e.Kind, e.Name, e.Err)
}

func (e *APIServerUnreachableError) Unwrap() error { return e.Err }

// APIServerAnswerError reports an answer that carries no object: a status other
// than 200, or a body that is not one JSON object of a bounded size.
type APIServerAnswerError struct {
	Kind   string
	Name   string
	Status int
	Reason string
}

func (e *APIServerAnswerError) Error() string {
	return fmt.Sprintf("read %s %q: the Kubernetes API server answered with status %d: %s",
		e.Kind, e.Name, e.Status, e.Reason)
}

// IncompleteObjectError names the field of an object that is missing or holds a
// value the platform cannot act on.
type IncompleteObjectError struct {
	Kind  string
	Name  string
	Field string
}

func (e *IncompleteObjectError) Error() string {
	return fmt.Sprintf("%s %q: %s is missing or has a value that cannot be used", e.Kind, e.Name, e.Field)
}

// PodUIDMismatchError refuses a pod that is not the one asked for but another
// one of the same name.
type PodUIDMismatchError struct {
	Namespace string
	Pod       string
	Asked     string
	Have      string
}

func (e *PodUIDMismatchError) Error() string {
	return fmt.Sprintf("pod %s/%s has UID %q, not %q", e.Namespace, e.Pod, e.Have, e.Asked)
}

// PodOnOtherNodeError refuses a pod that is not on the node that asks.
type PodOnOtherNodeError struct {
	Namespace string
	Pod       string
	Asked     string
	Have      string
}

func (e *PodOnOtherNodeError) Error() string {
	return fmt.Sprintf("pod %s/%s is on node %q, not on %q", e.Namespace, e.Pod, e.Have, e.Asked)
}

// PodEndedError refuses a pod whose containers have all ended.
type PodEndedError struct {
	Namespace string
	Pod       string
	Phase     string
}

func (e *PodEndedError) Error() string {
	return fmt.Sprintf("pod %s/%s has ended: its phase is %s", e.Namespace, e.Pod, e.Phase)
}

// PodNamesNoClaimError refuses a pod that names no claim at all.
type PodNamesNoClaimError struct {
	Namespace string
	Pod       string
}

func (e *PodNamesNoClaimError) Error() string {
	return fmt.Sprintf("pod %s/%s names no claim", e.Namespace, e.Pod)
}

// ShareOfOtherClaimError refuses a share that was made for none of the claims
// the pod names.
type ShareOfOtherClaimError struct {
	Namespace string
	Pod       string
	Share     string
}

func (e *ShareOfOtherClaimError) Error() string {
	return fmt.Sprintf("share %q was made for no claim that pod %s/%s names", e.Share, e.Namespace, e.Pod)
}

// VolumeMismatchError refuses a volume object that does not tie the claim to
// its own share; Field is the one that differs.
type VolumeMismatchError struct {
	Volume string
	Field  string
	Have   string
	Want   string
}

func (e *VolumeMismatchError) Error() string {
	return fmt.Sprintf("PersistentVolume %q: %s is %q, not %q", e.Volume, e.Field, e.Have, e.Want)
}
