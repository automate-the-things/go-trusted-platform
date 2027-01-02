# Copyright (c) 2025 Jeremy Hahn
# Copyright (c) 2025 Automate The Things, LLC
#
# This file is part of go-trusted-platform.

package attestation.host

import rego.v1

# Default deny
default allow := false

# Allow if the Verifier accepted the evidence and the firmware is new enough.
# The Verifier holds the reference values and compares the measurements with
# them; this policy takes its result and compares no measurement itself.
allow if {
	verifier_accepted
	valid_firmware
}

# A rule of its own, so that an absent result is refused with a message too
verifier_result_given if {
	is_object(input.verifier_result)
}

# Only the boolean true is an acceptance
verifier_accepted if {
	input.verifier_result.verified == true
}

# Validate the firmware version
valid_firmware if {
	not data.firmware_requirements
}

valid_firmware if {
	data.firmware_requirements
	input.firmware_version
	semver.compare(input.firmware_version, data.firmware_requirements.min_version) >= 0
}

# Collect violations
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
	data.firmware_requirements
	not input.firmware_version
	msg := "Firmware version not provided"
}

violations contains msg if {
	data.firmware_requirements
	input.firmware_version
	semver.compare(input.firmware_version, data.firmware_requirements.min_version) < 0
	msg := sprintf("Firmware version %v is below minimum required %v", [input.firmware_version, data.firmware_requirements.min_version])
}
