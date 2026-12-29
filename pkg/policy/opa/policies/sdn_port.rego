# Copyright (c) 2025 Jeremy Hahn
# Copyright (c) 2025 Automate The Things, LLC
#
# This file is part of go-trusted-platform.
#
# go-trusted-platform is dual-licensed:
#
# 1. GNU Affero General Public License v3.0 (AGPL-3.0)
#    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
#
# 2. Commercial License
#    Contact licensing@automatethethings.com for commercial licensing options.

# Package sdn.port decides SDN port admission from a device certificate's
# evidence (#2612). It reproduces, case for case, the Go rules of
# pkg/sdn/policy: the undeclared-zone check of ExtractPolicy and
# ValidateAdmissionZone.
#
# Input:
#   tenant            the certificate's tenant; a port without one is denied
#   zone              the certificate's zone; absent or "" is zone-less
#   zones             the resolved zone set: [{name, oob, lifecycle_role}]
#   quarantine_zone   where an undeclared zone is placed ("quarantine" if absent)
#   admission_zone    the zone a device profile names, when it names one
#   privileged_paths  the zone set's audited privileged paths: [{from, to}],
#                     computed in Go (zone.PrivilegedPaths), not here
#
# Each violation carries details.zone: the placement zone for
# zone_not_declared, the refused zone for admission_zone. The admission
# message is the Go refusal reason verbatim.
package sdn.port

import rego.v1

default allow := false

allow if count(violations) == 0

# The admission refusal reasons of pkg/sdn/policy/admission.go.
reason_undeclared := "the zone is not declared"

reason_oob := "it is the out-of-band zone (BMCs only)"

reason_transit := "transit carries the gateway edge only"

reason_fabric := "fabric is the VXLAN underlay; a device joins it as a VTEP, not as an access port"

reason_lifecycle := "it is a lifecycle zone with its own phase (provisioning, quarantine)"

reason_control := "control-plane admits a device only when the zone set opens an audited privileged path into it"

zones := object.get(input, "zones", [])

declared contains z.name if some z in zones

# A port without a tenant is refused, as ExtractTenantID refuses it.
tenant_missing if object.get(input, "tenant", "") == ""

violations contains {
	"rule": "tenant_missing",
	"message": "the certificate names no tenant",
	"severity": "error",
} if tenant_missing

# The certificate's zone. With a zone set configured, a zone outside it is
# placed in the quarantine zone; with none, the zone is taken as it is.
certificate_zone := object.get(input, "zone", "")

quarantine_zone := q if {
	q := object.get(input, "quarantine_zone", "")
	q != ""
} else := "quarantine"

zone_undeclared if {
	certificate_zone != ""
	count(zones) > 0
	not certificate_zone in declared
}

violations contains {
	"rule": "zone_not_declared",
	"message": sprintf("certificate zone %q is not declared; the port is placed in %q", [certificate_zone, quarantine_zone]),
	"severity": "error",
	"details": {"zone": quarantine_zone, "certificate_zone": certificate_zone},
} if zone_undeclared

# The zone a device profile names. Only the first refusal that matches is
# returned, in the order of ValidateAdmissionZone.
admission_zone := object.get(input, "admission_zone", "")

# The first zone of that name, as ValidateAdmissionZone takes it.
admission_matches := [z | some z in zones; z.name == admission_zone]

admission_config := admission_matches[0]

control_plane_path if {
	some p in object.get(input, "privileged_paths", [])
	p.to == "control-plane"
}

first_refusal := reason_undeclared if {
	count(admission_matches) == 0
} else := reason_oob if {
	object.get(admission_config, "oob", false) == true
} else := reason_transit if {
	admission_zone == "transit"
} else := reason_fabric if {
	admission_zone == "fabric"
} else := reason_lifecycle if {
	object.get(admission_config, "lifecycle_role", "") != ""
} else := reason_control if {
	admission_zone == "control-plane"
	not control_plane_path
}

violations contains {
	"rule": "admission_zone",
	"message": first_refusal,
	"severity": "error",
	"details": {"zone": admission_zone},
} if {
	admission_zone != ""
	first_refusal
}
