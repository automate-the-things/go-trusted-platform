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

package main

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// powerServer records the power calls the binding makes and answers each
// with a fixed transition from off to on.
type powerServer struct {
	platformv1.UnimplementedBMCServiceServer
	calls   []string
	profile uint64
	refuse  error
}

func (s *powerServer) answer(op string, req *platformv1.BMCPowerRequest) (*platformv1.BMCPowerResponse, error) {
	s.calls = append(s.calls, op)
	s.profile = req.GetProfileId()
	if s.refuse != nil {
		return nil, s.refuse
	}
	return &platformv1.BMCPowerResponse{
		PreviousState: platformv1.BMCPowerState_BMC_POWER_STATE_OFF,
		CurrentState:  platformv1.BMCPowerState_BMC_POWER_STATE_ON,
	}, nil
}

func (s *powerServer) PowerOn(_ context.Context, req *platformv1.BMCPowerRequest) (*platformv1.BMCPowerResponse, error) {
	return s.answer("on", req)
}

func (s *powerServer) PowerOff(_ context.Context, req *platformv1.BMCPowerRequest) (*platformv1.BMCPowerResponse, error) {
	return s.answer("off", req)
}

func (s *powerServer) PowerReset(_ context.Context, req *platformv1.BMCPowerRequest) (*platformv1.BMCPowerResponse, error) {
	return s.answer("reset", req)
}

func (s *powerServer) PowerCycle(_ context.Context, req *platformv1.BMCPowerRequest) (*platformv1.BMCPowerResponse, error) {
	return s.answer("cycle", req)
}

func (s *powerServer) PowerStatus(_ context.Context, req *platformv1.BMCPowerStatusRequest) (*platformv1.BMCPowerStatusResponse, error) {
	s.calls = append(s.calls, "status")
	s.profile = req.GetProfileId()
	return &platformv1.BMCPowerStatusResponse{State: platformv1.BMCPowerState_BMC_POWER_STATE_ON}, nil
}

func bmcBindingOver(t *testing.T, registry *embedded.ServiceRegistry) *BMCBinding {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	conn := NewConnectionBinding(logger)
	cl, err := platform.NewClient(
		context.Background(),
		platform.WithOnlyProtocol(platform.ProtocolEmbedded),
		platform.WithEmbeddedServices(registry),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := cl.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	conn.SetClient(&cl)
	return NewBMCBinding(logger, conn)
}

func TestBMCBinding_PowerActionsCallTheirOperation(t *testing.T) {
	server := &powerServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	actions := []struct {
		op   string
		call func(uint64) (map[string]interface{}, error)
	}{
		{"on", binding.PowerOn},
		{"off", binding.PowerOff},
		{"reset", binding.PowerReset},
		{"cycle", binding.PowerCycle},
	}
	for i, a := range actions {
		profile := uint64(7 + i)
		result, err := a.call(profile)
		if err != nil {
			t.Fatalf("%s: %v", a.op, err)
		}
		if got := server.calls[len(server.calls)-1]; got != a.op {
			t.Fatalf("%s called %q", a.op, got)
		}
		if server.profile != profile {
			t.Fatalf("%s sent profile %d, want %d", a.op, server.profile, profile)
		}
		if result["previousState"] != "BMC_POWER_STATE_OFF" || result["currentState"] != "BMC_POWER_STATE_ON" {
			t.Fatalf("%s result = %v, want off to on", a.op, result)
		}
	}
}

func TestBMCBinding_PowerStatusReturnsTheState(t *testing.T) {
	server := &powerServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.PowerStatus(3)
	if err != nil {
		t.Fatalf("PowerStatus: %v", err)
	}
	if server.profile != 3 || result["state"] != "BMC_POWER_STATE_ON" {
		t.Fatalf("profile %d, result %v; want profile 3 and state on", server.profile, result)
	}
}

func TestBMCBinding_PowerReturnsTheRefusal(t *testing.T) {
	server := &powerServer{refuse: status.Error(codes.FailedPrecondition, "no BMC credentials")}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	if _, err := binding.PowerOn(1); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("PowerOn error = %v, want FailedPrecondition", err)
	}
}

func TestBMCBinding_PowerNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewBMCBinding(logger, NewConnectionBinding(logger))

	if _, err := binding.PowerStatus(1); err == nil {
		t.Fatal("PowerStatus without a connection returned no error")
	}
}

func TestNewGUIBindings_ExposesTheBMCBinding(t *testing.T) {
	conn, bindings := newGUIBindings(slog.New(slog.NewTextHandler(io.Discard, nil)))

	var bmc *BMCBinding
	for _, b := range bindings {
		if found, ok := b.(*BMCBinding); ok {
			bmc = found
		}
	}
	if bmc == nil {
		t.Fatalf("bindings = %T, want a *BMCBinding among them", bindings)
	}
	if bmc.conn != conn {
		t.Fatal("the BMC binding does not share the window's connection")
	}
}

// bootServer answers the boot-device calls and records what it was sent.
type bootServer struct {
	platformv1.UnimplementedBMCServiceServer
	profile    uint64
	device     platformv1.BMCBootDevice
	persistent bool
}

func (s *bootServer) SetBootDevice(_ context.Context, req *platformv1.BMCSetBootDeviceRequest) (*platformv1.BMCSetBootDeviceResponse, error) {
	s.profile = req.GetProfileId()
	s.device = req.GetDevice()
	s.persistent = req.GetPersistent()
	return &platformv1.BMCSetBootDeviceResponse{Device: req.GetDevice()}, nil
}

func (s *bootServer) GetBootDevice(_ context.Context, req *platformv1.BMCGetBootDeviceRequest) (*platformv1.BMCGetBootDeviceResponse, error) {
	s.profile = req.GetProfileId()
	return &platformv1.BMCGetBootDeviceResponse{Device: platformv1.BMCBootDevice_BMC_BOOT_DEVICE_DISK}, nil
}

func TestBMCBinding_SetBootDeviceSendsTheDevice(t *testing.T) {
	server := &bootServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.SetBootDevice(5, "BMC_BOOT_DEVICE_PXE", true)
	if err != nil {
		t.Fatalf("SetBootDevice: %v", err)
	}
	if server.profile != 5 || server.device != platformv1.BMCBootDevice_BMC_BOOT_DEVICE_PXE || !server.persistent {
		t.Fatalf("server got profile %d device %v persistent %v; want 5, PXE, true", server.profile, server.device, server.persistent)
	}
	if result["device"] != "BMC_BOOT_DEVICE_PXE" {
		t.Fatalf("result = %v, want device PXE", result)
	}
}

func TestBMCBinding_SetBootDeviceRefusesAnUnknownDevice(t *testing.T) {
	server := &bootServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	for _, device := range []string{"floppy", "", "BMC_BOOT_DEVICE_UNSPECIFIED"} {
		if _, err := binding.SetBootDevice(5, device, false); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("SetBootDevice(%q) error = %v, want InvalidArgument", device, err)
		}
	}
	if server.profile != 0 {
		t.Fatal("an unknown device reached the server")
	}
}

func TestBMCBinding_GetBootDeviceReturnsTheDevice(t *testing.T) {
	server := &bootServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.GetBootDevice(4)
	if err != nil {
		t.Fatalf("GetBootDevice: %v", err)
	}
	if server.profile != 4 || result["device"] != "BMC_BOOT_DEVICE_DISK" {
		t.Fatalf("profile %d, result %v; want profile 4 and device disk", server.profile, result)
	}
}

func TestBMCBinding_BootDeviceNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewBMCBinding(logger, NewConnectionBinding(logger))

	if _, err := binding.GetBootDevice(1); err == nil {
		t.Fatal("GetBootDevice without a connection returned no error")
	}
	if _, err := binding.SetBootDevice(1, "BMC_BOOT_DEVICE_DISK", false); err == nil {
		t.Fatal("SetBootDevice without a connection returned no error")
	}
}

// mediaServer answers the virtual-media calls and records what it was sent.
type mediaServer struct {
	platformv1.UnimplementedBMCServiceServer
	profile   uint64
	isoURL    string
	unmounted bool
}

func (s *mediaServer) MountISO(_ context.Context, req *platformv1.BMCMountISORequest) (*platformv1.BMCMountISOResponse, error) {
	s.profile = req.GetProfileId()
	s.isoURL = req.GetIsoUrl()
	return &platformv1.BMCMountISOResponse{Mounted: true}, nil
}

func (s *mediaServer) UnmountISO(_ context.Context, req *platformv1.BMCUnmountISORequest) (*platformv1.BMCUnmountISOResponse, error) {
	s.profile = req.GetProfileId()
	s.unmounted = true
	return &platformv1.BMCUnmountISOResponse{}, nil
}

func (s *mediaServer) VirtualMediaStatus(_ context.Context, req *platformv1.BMCVirtualMediaStatusRequest) (*platformv1.BMCVirtualMediaStatusResponse, error) {
	s.profile = req.GetProfileId()
	return &platformv1.BMCVirtualMediaStatusResponse{Mounted: true, ImageUrl: "http://boot/x.iso", MediaType: "CD"}, nil
}

func TestBMCBinding_MountISOSendsTheURL(t *testing.T) {
	server := &mediaServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.MountISO(6, "http://boot/x.iso")
	if err != nil {
		t.Fatalf("MountISO: %v", err)
	}
	if server.profile != 6 || server.isoURL != "http://boot/x.iso" {
		t.Fatalf("server got profile %d url %q; want 6 and the ISO URL", server.profile, server.isoURL)
	}
	if result["mounted"] != true {
		t.Fatalf("result = %v, want mounted", result)
	}
}

func TestBMCBinding_MountISORefusesAnEmptyURL(t *testing.T) {
	server := &mediaServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	for _, url := range []string{"", "   "} {
		if _, err := binding.MountISO(6, url); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("MountISO(%q) error = %v, want InvalidArgument", url, err)
		}
	}
	if server.profile != 0 {
		t.Fatal("an empty ISO URL reached the server")
	}
}

func TestBMCBinding_UnmountISOCallsTheServer(t *testing.T) {
	server := &mediaServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	if _, err := binding.UnmountISO(7); err != nil {
		t.Fatalf("UnmountISO: %v", err)
	}
	if server.profile != 7 || !server.unmounted {
		t.Fatalf("server got profile %d unmounted %v; want 7, true", server.profile, server.unmounted)
	}
}

func TestBMCBinding_VirtualMediaStatusReturnsTheMedia(t *testing.T) {
	server := &mediaServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.VirtualMediaStatus(8)
	if err != nil {
		t.Fatalf("VirtualMediaStatus: %v", err)
	}
	if server.profile != 8 || result["mounted"] != true || result["imageUrl"] != "http://boot/x.iso" || result["mediaType"] != "CD" {
		t.Fatalf("profile %d, result %v; want profile 8 and the mounted CD", server.profile, result)
	}
}

func TestBMCBinding_VirtualMediaNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewBMCBinding(logger, NewConnectionBinding(logger))

	if _, err := binding.MountISO(1, "http://boot/x.iso"); err == nil {
		t.Fatal("MountISO without a connection returned no error")
	}
	if _, err := binding.UnmountISO(1); err == nil {
		t.Fatal("UnmountISO without a connection returned no error")
	}
	if _, err := binding.VirtualMediaStatus(1); err == nil {
		t.Fatal("VirtualMediaStatus without a connection returned no error")
	}
}

// inventoryServer answers GetSensors and GetSystemInfo and records the
// profile each call asked for.
type inventoryServer struct {
	platformv1.UnimplementedBMCServiceServer
	profile uint64
}

func (s *inventoryServer) GetSensors(_ context.Context, req *platformv1.BMCGetSensorsRequest) (*platformv1.BMCGetSensorsResponse, error) {
	s.profile = req.GetProfileId()
	return &platformv1.BMCGetSensorsResponse{Sensors: []*platformv1.BMCSensorReading{
		{Name: "CPU Temp", Value: 42.5, Units: "C", Status: "ok"},
		{Name: "Fan 1", Value: 3600, Units: "RPM", Status: "ok"},
	}}, nil
}

func (s *inventoryServer) GetSystemInfo(_ context.Context, req *platformv1.BMCGetSystemInfoRequest) (*platformv1.BMCGetSystemInfoResponse, error) {
	s.profile = req.GetProfileId()
	return &platformv1.BMCGetSystemInfoResponse{
		Manufacturer:    "Dell",
		Product:         "R640",
		SerialNumber:    "SN-1",
		FirmwareVersion: "7.00",
		BiosVersion:     "2.19",
		PowerState:      platformv1.BMCPowerState_BMC_POWER_STATE_ON,
	}, nil
}

func TestBMCBinding_GetSensorsReturnsTheReadings(t *testing.T) {
	server := &inventoryServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.GetSensors(9)
	if err != nil {
		t.Fatalf("GetSensors: %v", err)
	}
	sensors, ok := result["sensors"].([]interface{})
	if server.profile != 9 || !ok || len(sensors) != 2 {
		t.Fatalf("profile %d, result %v; want profile 9 and two readings", server.profile, result)
	}
	first, ok := sensors[0].(map[string]interface{})
	if !ok || first["name"] != "CPU Temp" || first["value"] != 42.5 || first["units"] != "C" || first["status"] != "ok" {
		t.Fatalf("first reading %v; want CPU Temp 42.5 C ok", sensors[0])
	}
}

func TestBMCBinding_GetSystemInfoReturnsTheInventory(t *testing.T) {
	server := &inventoryServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.GetSystemInfo(4)
	if err != nil {
		t.Fatalf("GetSystemInfo: %v", err)
	}
	if server.profile != 4 || result["manufacturer"] != "Dell" || result["product"] != "R640" ||
		result["serialNumber"] != "SN-1" || result["firmwareVersion"] != "7.00" ||
		result["biosVersion"] != "2.19" || result["powerState"] != "BMC_POWER_STATE_ON" {
		t.Fatalf("profile %d, result %v; want profile 4 and the R640 inventory", server.profile, result)
	}
}

func TestBMCBinding_InventoryNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewBMCBinding(logger, NewConnectionBinding(logger))

	if _, err := binding.GetSensors(1); err == nil {
		t.Fatal("GetSensors without a connection returned no error")
	}
	if _, err := binding.GetSystemInfo(1); err == nil {
		t.Fatal("GetSystemInfo without a connection returned no error")
	}
}

// provisionServer answers Provision and ProvisionStatus and records what
// each call asked for.
type provisionServer struct {
	platformv1.UnimplementedBMCServiceServer
	profile uint64
	isoURL  string
}

func (s *provisionServer) Provision(_ context.Context, req *platformv1.BMCProvisionRequest) (*platformv1.BMCProvisionResponse, error) {
	s.profile = req.GetProfileId()
	s.isoURL = req.GetIsoUrl()
	return &platformv1.BMCProvisionResponse{
		ProvisionId: "prov-1",
		Status:      platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_PENDING,
	}, nil
}

func (s *provisionServer) ProvisionStatus(_ context.Context, req *platformv1.BMCProvisionStatusRequest) (*platformv1.BMCProvisionStatusResponse, error) {
	s.profile = req.GetProfileId()
	return &platformv1.BMCProvisionStatusResponse{
		Status:  platformv1.BMCProvisioningStatus_BMC_PROVISIONING_STATUS_INSTALLING,
		Message: "installing the OS",
	}, nil
}

func TestBMCBinding_ProvisionSendsTheProfileAndURL(t *testing.T) {
	server := &provisionServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.Provision(6, "  http://images.example/alpine.iso ")
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if server.profile != 6 || server.isoURL != "http://images.example/alpine.iso" {
		t.Fatalf("server saw profile %d url %q; want 6 and the trimmed URL", server.profile, server.isoURL)
	}
	if result["provisionId"] != "prov-1" || result["status"] != "BMC_PROVISIONING_STATUS_PENDING" {
		t.Fatalf("result %v; want prov-1 PENDING", result)
	}
}

func TestBMCBinding_ProvisionStatusReturnsTheProgress(t *testing.T) {
	server := &provisionServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.ProvisionStatus(8)
	if err != nil {
		t.Fatalf("ProvisionStatus: %v", err)
	}
	if server.profile != 8 || result["status"] != "BMC_PROVISIONING_STATUS_INSTALLING" || result["message"] != "installing the OS" {
		t.Fatalf("profile %d, result %v; want profile 8 INSTALLING", server.profile, result)
	}
}

func TestBMCBinding_ProvisionNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewBMCBinding(logger, NewConnectionBinding(logger))

	if _, err := binding.Provision(1, ""); err == nil {
		t.Fatal("Provision without a connection returned no error")
	}
	if _, err := binding.ProvisionStatus(1); err == nil {
		t.Fatal("ProvisionStatus without a connection returned no error")
	}
}

// certServer answers GetWebCertificate with a fixed certificate and records
// the profile it was asked for.
type certServer struct {
	platformv1.UnimplementedBMCServiceServer
	profile uint64
}

func (s *certServer) GetWebCertificate(_ context.Context, req *platformv1.BMCGetWebCertificateRequest) (*platformv1.BMCGetWebCertificateResponse, error) {
	s.profile = req.GetProfileId()
	return &platformv1.BMCGetWebCertificateResponse{
		Subject:                 "CN=bmc-7",
		Issuer:                  "CN=Platform CA",
		SerialNumber:            "0a1b",
		DaysRemaining:           90,
		SubjectAlternativeNames: []string{"bmc-7.example"},
		Fingerprint:             "AB:CD",
	}, nil
}

func TestBMCBinding_GetWebCertificateReturnsTheCertificate(t *testing.T) {
	server := &certServer{}
	binding := bmcBindingOver(t, &embedded.ServiceRegistry{Daemon: platformv1.UnimplementedPlatformDaemonServer{}, BMC: server})

	result, err := binding.GetWebCertificate(7)
	if err != nil {
		t.Fatalf("GetWebCertificate: %v", err)
	}
	if server.profile != 7 || result["subject"] != "CN=bmc-7" || result["issuer"] != "CN=Platform CA" ||
		result["serialNumber"] != "0a1b" || result["fingerprint"] != "AB:CD" {
		t.Fatalf("profile %d, result %v; want profile 7 and the bmc-7 certificate", server.profile, result)
	}
}

func TestBMCBinding_GetWebCertificateNeedsAConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	binding := NewBMCBinding(logger, NewConnectionBinding(logger))

	if _, err := binding.GetWebCertificate(1); err == nil {
		t.Fatal("GetWebCertificate without a connection returned no error")
	}
}
