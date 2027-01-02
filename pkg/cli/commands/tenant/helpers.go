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

package tenant

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdktenant "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tenant"
)

// formatTime formats a time.Time for display.
func formatTime(t time.Time) string {
	if t.IsZero() {
		return "N/A"
	}
	return t.UTC().Format(time.RFC3339)
}

// formatQuotaValue formats a quota value for display
func formatQuotaValue(value int64, suffix string) string {
	if value <= 0 {
		return "unlimited"
	}
	if suffix != "" {
		return fmt.Sprintf("%d %s", value, suffix)
	}
	return fmt.Sprintf("%d", value)
}

// formatState formats a domain TenantState for display.
func formatState(state sdktenant.TenantState) string {
	return string(state)
}

// formatIsolationClass formats a domain IsolationClass for display.
func formatIsolationClass(class sdktenant.IsolationClass) string {
	if class == "" {
		return "none"
	}
	return string(class)
}

// formatLabels formats a label map for display
func formatLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(labels))
	for k, v := range labels {
		parts = append(parts, fmt.Sprintf("%s=%s", k, v))
	}
	return strings.Join(parts, ", ")
}

// formatAnnotations formats an annotation map for display
func formatAnnotations(annotations map[string]string) string {
	return formatLabels(annotations)
}

// printTenantDetails prints tenant details from domain types in a formatted way.
func printTenantDetails(printer *cli.Printer, t *sdktenant.Tenant) {
	printer.PrintKeyValue("ID", t.ID)
	printer.PrintKeyValue("Name", t.Name)
	printer.PrintKeyValue("Display Name", t.DisplayName)
	printer.PrintKeyValue("State", formatState(t.State))
	printer.PrintKeyValue("Isolation Class", formatIsolationClass(t.IsolationClass))
	if t.VRF != nil {
		printer.PrintKeyValue("VRF", t.VRF.Name)
		printer.PrintKeyValue("L3VNI", strconv.FormatUint(uint64(t.VRF.L3VNI), 10))
	} else {
		printer.PrintKeyValue("VRF", "none")
	}

	fmt.Println()
	printer.PrintKeyValue("Labels", formatLabels(t.Labels))
	printer.PrintKeyValue("Annotations", formatAnnotations(t.Annotations))

	fmt.Println()
	printer.PrintKeyValue("Created At", formatTime(t.CreatedAt))
	printer.PrintKeyValue("Updated At", formatTime(t.UpdatedAt))

	if t.ComputeQuota != nil {
		fmt.Println()
		printComputeQuota(printer, t.ComputeQuota)
	}

	if t.NetworkQuota != nil {
		fmt.Println()
		printNetworkQuota(printer, t.NetworkQuota)
	}

	if t.StorageQuota != nil {
		fmt.Println()
		printStorageQuota(printer, t.StorageQuota)
	}
}

// invitationDetail is the JSON and YAML shape of an invitation returned by
// the owner-invitation path, field for field.
type invitationDetail struct {
	ID          uint64 `json:"id" yaml:"id"`
	Token       string `json:"token" yaml:"token"`
	TenantID    string `json:"tenant_id" yaml:"tenant_id"`
	Email       string `json:"email" yaml:"email"`
	Role        string `json:"role" yaml:"role"`
	Status      string `json:"status" yaml:"status"`
	ExpiresAt   string `json:"expires_at" yaml:"expires_at"`
	CreatedAt   string `json:"created_at" yaml:"created_at"`
	AcceptedAt  string `json:"accepted_at,omitempty" yaml:"accepted_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
	InvitedByID uint64 `json:"invited_by_id" yaml:"invited_by_id"`
}

// formatTimestamp renders a proto timestamp as RFC 3339, or "" when unset.
func formatTimestamp(ts *timestamppb.Timestamp) string {
	if ts == nil {
		return ""
	}
	return ts.AsTime().UTC().Format(time.RFC3339)
}

// toInvitationDetail converts the wire invitation; nil gives the zero value.
func toInvitationDetail(inv *platformv1.Invitation) invitationDetail {
	if inv == nil {
		return invitationDetail{}
	}
	return invitationDetail{
		ID:          inv.GetId(),
		Token:       inv.GetToken(),
		TenantID:    inv.GetTenantId(),
		Email:       inv.GetEmail(),
		Role:        inv.GetRole(),
		Status:      inv.GetStatus().String(),
		ExpiresAt:   formatTimestamp(inv.GetExpiresAt()),
		CreatedAt:   formatTimestamp(inv.GetCreatedAt()),
		AcceptedAt:  formatTimestamp(inv.GetAcceptedAt()),
		UpdatedAt:   formatTimestamp(inv.GetUpdatedAt()),
		InvitedByID: inv.GetInvitedById(),
	}
}

// printInvitationDetails prints an invitation as key-value lines.
// printInvitationDetails writes an invitation as key-value lines to w and
// returns the first write error, so a caller never reports a token it failed
// to deliver as printed.
func printInvitationDetails(w io.Writer, inv *platformv1.Invitation) error {
	d := toInvitationDetail(inv)
	orNA := func(s string) string {
		if s == "" {
			return "N/A"
		}
		return s
	}
	rows := [][2]string{
		{"Invitation ID", fmt.Sprintf("%d", d.ID)},
		{"Tenant ID", d.TenantID},
		{"Email", d.Email},
		{"Role", d.Role},
		{"Status", d.Status},
		{"Expires At", orNA(d.ExpiresAt)},
		{"Created At", orNA(d.CreatedAt)},
		{"Updated At", orNA(d.UpdatedAt)},
		{"Accepted At", orNA(d.AcceptedAt)},
		{"Invited By ID", fmt.Sprintf("%d", d.InvitedByID)},
		{"Token", d.Token},
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(w, "%s: %s\n", row[0], row[1]); err != nil {
			return err
		}
	}
	return nil
}

// printComputeQuota prints compute quota details from domain types.
func printComputeQuota(printer *cli.Printer, quota *sdktenant.ComputeQuota) {
	fmt.Println("Compute Quotas:")
	printer.PrintKeyValue("  Max VMs", formatQuotaValue(quota.MaxVMs, ""))
	printer.PrintKeyValue("  Max Containers", formatQuotaValue(quota.MaxContainers, ""))
	printer.PrintKeyValue("  Max vCPUs", formatQuotaValue(quota.MaxVCPUs, ""))
	printer.PrintKeyValue("  Max Memory", formatQuotaValue(quota.MaxMemoryMB, "MB"))
}

// printNetworkQuota prints network quota details from domain types.
func printNetworkQuota(printer *cli.Printer, quota *sdktenant.NetworkQuota) {
	fmt.Println("Network Quotas:")
	printer.PrintKeyValue("  Max Bridges", formatQuotaValue(quota.MaxBridges, ""))
	printer.PrintKeyValue("  Max Ports", formatQuotaValue(quota.MaxPorts, ""))
	printer.PrintKeyValue("  Max Bandwidth", formatQuotaValue(quota.MaxBandwidthMbps, "Mbps"))
}

// printStorageQuota prints storage quota details from domain types.
func printStorageQuota(printer *cli.Printer, quota *sdktenant.StorageQuota) {
	fmt.Println("Storage Quotas:")
	printer.PrintKeyValue("  Max Volumes", formatQuotaValue(quota.MaxVolumesGB, "GB"))
	printer.PrintKeyValue("  Max Snapshots", formatQuotaValue(quota.MaxSnapshots, ""))
}

// TenantSummary is a simplified tenant representation for JSON/YAML output
type TenantSummary struct {
	ID          string            `json:"id" yaml:"id"`
	Name        string            `json:"name" yaml:"name"`
	DisplayName string            `json:"display_name" yaml:"display_name"`
	State       string            `json:"state" yaml:"state"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
	CreatedAt   string            `json:"created_at" yaml:"created_at"`
	UpdatedAt   string            `json:"updated_at" yaml:"updated_at"`
}

// QuotaSummary is a quota representation for JSON/YAML output
type QuotaSummary struct {
	TenantID string         `json:"tenant_id" yaml:"tenant_id"`
	Compute  ComputeSummary `json:"compute" yaml:"compute"`
	Network  NetworkSummary `json:"network" yaml:"network"`
	Storage  StorageSummary `json:"storage" yaml:"storage"`
}

// ComputeSummary is a compute quota representation
type ComputeSummary struct {
	MaxVMs        int64 `json:"max_vms" yaml:"max_vms"`
	MaxContainers int64 `json:"max_containers" yaml:"max_containers"`
	MaxVCPUs      int64 `json:"max_vcpus" yaml:"max_vcpus"`
	MaxMemoryMB   int64 `json:"max_memory_mb" yaml:"max_memory_mb"`
}

// NetworkSummary is a network quota representation
type NetworkSummary struct {
	MaxBridges       int64 `json:"max_bridges" yaml:"max_bridges"`
	MaxPorts         int64 `json:"max_ports" yaml:"max_ports"`
	MaxBandwidthMbps int64 `json:"max_bandwidth_mbps" yaml:"max_bandwidth_mbps"`
}

// StorageSummary is a storage quota representation
type StorageSummary struct {
	MaxVolumesGB int64 `json:"max_volumes_gb" yaml:"max_volumes_gb"`
	MaxSnapshots int64 `json:"max_snapshots" yaml:"max_snapshots"`
}

// toQuotaSummary converts a domain Tenant to QuotaSummary.
func toQuotaSummary(tenantID string, t *sdktenant.Tenant) *QuotaSummary {
	summary := &QuotaSummary{
		TenantID: tenantID,
		Compute:  ComputeSummary{},
		Network:  NetworkSummary{},
		Storage:  StorageSummary{},
	}

	if t.ComputeQuota != nil {
		summary.Compute = ComputeSummary{
			MaxVMs:        t.ComputeQuota.MaxVMs,
			MaxContainers: t.ComputeQuota.MaxContainers,
			MaxVCPUs:      t.ComputeQuota.MaxVCPUs,
			MaxMemoryMB:   t.ComputeQuota.MaxMemoryMB,
		}
	}

	if t.NetworkQuota != nil {
		summary.Network = NetworkSummary{
			MaxBridges:       t.NetworkQuota.MaxBridges,
			MaxPorts:         t.NetworkQuota.MaxPorts,
			MaxBandwidthMbps: t.NetworkQuota.MaxBandwidthMbps,
		}
	}

	if t.StorageQuota != nil {
		summary.Storage = StorageSummary{
			MaxVolumesGB: t.StorageQuota.MaxVolumesGB,
			MaxSnapshots: t.StorageQuota.MaxSnapshots,
		}
	}

	return summary
}

// UsageSummary is a usage representation for JSON/YAML output
// Note: Usage is tracked separately from quotas via TenantUsage messages
type UsageSummary struct {
	TenantID string              `json:"tenant_id" yaml:"tenant_id"`
	Compute  ComputeUsageSummary `json:"compute" yaml:"compute"`
	Network  NetworkUsageSummary `json:"network" yaml:"network"`
	Storage  StorageUsageSummary `json:"storage" yaml:"storage"`
}

// ComputeUsageSummary is a compute usage representation
type ComputeUsageSummary struct {
	VMs        UsageItem `json:"vms" yaml:"vms"`
	Containers UsageItem `json:"containers" yaml:"containers"`
	VCPUs      UsageItem `json:"vcpus" yaml:"vcpus"`
	MemoryMB   UsageItem `json:"memory_mb" yaml:"memory_mb"`
}

// NetworkUsageSummary is a network usage representation
type NetworkUsageSummary struct {
	Bridges       UsageItem `json:"bridges" yaml:"bridges"`
	Ports         UsageItem `json:"ports" yaml:"ports"`
	BandwidthMbps UsageItem `json:"bandwidth_mbps" yaml:"bandwidth_mbps"`
}

// StorageUsageSummary is a storage usage representation
type StorageUsageSummary struct {
	VolumesGB UsageItem `json:"volumes_gb" yaml:"volumes_gb"`
	Snapshots UsageItem `json:"snapshots" yaml:"snapshots"`
}

// UsageItem represents used/max values
type UsageItem struct {
	Used int64 `json:"used" yaml:"used"`
	Max  int64 `json:"max" yaml:"max"`
}

// toUsageSummary pairs what a tenant uses with its quota. Storage space in use
// is the tenant's disk usage in GB, set against its volume quota in GB. A
// quota the tenant does not have reads as 0, which the table shows as
// unlimited.
func toUsageSummary(t *sdktenant.Tenant, usage *platformv1.TenantUsage) *UsageSummary {
	compute := t.ComputeQuota
	if compute == nil {
		compute = &sdktenant.ComputeQuota{}
	}
	network := t.NetworkQuota
	if network == nil {
		network = &sdktenant.NetworkQuota{}
	}
	storage := t.StorageQuota
	if storage == nil {
		storage = &sdktenant.StorageQuota{}
	}

	return &UsageSummary{
		TenantID: t.ID,
		Compute: ComputeUsageSummary{
			VMs:        UsageItem{Used: usage.GetVms(), Max: compute.MaxVMs},
			Containers: UsageItem{Used: usage.GetContainers(), Max: compute.MaxContainers},
			VCPUs:      UsageItem{Used: usage.GetVcpus(), Max: compute.MaxVCPUs},
			MemoryMB:   UsageItem{Used: usage.GetMemoryMb(), Max: compute.MaxMemoryMB},
		},
		Network: NetworkUsageSummary{
			Bridges:       UsageItem{Used: usage.GetBridges(), Max: network.MaxBridges},
			Ports:         UsageItem{Used: usage.GetPorts(), Max: network.MaxPorts},
			BandwidthMbps: UsageItem{Used: usage.GetBandwidthMbps(), Max: network.MaxBandwidthMbps},
		},
		Storage: StorageUsageSummary{
			VolumesGB: UsageItem{Used: usage.GetDiskGb(), Max: storage.MaxVolumesGB},
			Snapshots: UsageItem{Used: usage.GetSnapshots(), Max: storage.MaxSnapshots},
		},
	}
}
