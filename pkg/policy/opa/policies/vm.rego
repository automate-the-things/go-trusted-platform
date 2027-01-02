# Copyright (c) 2025 Jeremy Hahn
# Copyright (c) 2025 Automate The Things, LLC
#
# This file is part of go-trusted-platform.

package attestation.vm

import rego.v1

# Default deny
default allow := false

# Allow if the VM is named and the Verifier accepted its evidence. The Verifier
# holds the reference values and compares the launch and runtime measurements
# with them; this policy takes its result and compares no measurement itself.
allow if {
	valid_vm_identity
	verifier_accepted
}

# Validate VM identity
valid_vm_identity if {
	input.vm_id
	input.vm_name
}

# A rule of its own, so that an absent result is refused with a message too
verifier_result_given if {
	is_object(input.verifier_result)
}

# Only the boolean true is an acceptance
verifier_accepted if {
	input.verifier_result.verified == true
}

# The VM is confidential only when the platform class the verifier appraised is
# one of the confidential classes. What the VM states about itself never counts;
# with no class set supplied, no class is confidential.
confidential_vm if {
	input.appraised_platform_class in data.confidential_platform_classes
}

# Validate memory encryption
memory_encrypted if {
	input.memory_encryption == true
}

# Collect violations
violations contains msg if {
	not input.vm_id
	msg := "VM ID not provided"
}

violations contains msg if {
	not input.vm_name
	msg := "VM name not provided"
}

violations contains msg if {
	not verifier_result_given
	msg := "No result of the Verifier provided"
}

violations contains msg if {
	verifier_result_given
	not verifier_accepted
	msg := "The Verifier did not accept the evidence"
}

# Name the checks the Verifier gave a reason for
violations contains msg if {
	not verifier_accepted
	some check in input.verifier_result.checks
	check.reason != ""
	msg := sprintf("Verifier check %v: %v", [check.name, check.reason])
}

violations contains msg if {
	data.require_confidential_vm == true
	not confidential_vm
	msg := "Confidential VM (SEV/TDX) is required but not enabled"
}

violations contains msg if {
	data.require_memory_encryption == true
	not memory_encrypted
	msg := "Memory encryption is required but not enabled"
}
