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

# Package container.builtin.privileged enforces privileged container restrictions.
package container.builtin.privileged

import rego.v1

# The shared engine reads allow and violations: allow holds when no deny
# fires, and each deny and warn message is a violation.
default allow := false

allow if count(deny) == 0

violations contains {"rule": "deny", "message": msg, "severity": "error"} if {
    some msg in deny
}

violations contains {"rule": "warn", "message": msg, "severity": "warning"} if {
    some msg in warn
}

# deny privileged containers without explicit approval
deny contains msg if {
    input.container.privileged == true
    not privileged_allowed
    msg := "privileged containers not allowed without explicit approval"
}

# deny privileged containers when device profile disallows them
deny contains msg if {
    input.container.privileged == true
    input.device_profile != null
    input.device_profile.allow_privileged == false
    msg := "privileged containers are disabled by device profile"
}

# warn about privileged containers even when allowed
warn contains msg if {
    input.container.privileged == true
    privileged_allowed
    msg := "container is running in privileged mode"
}

# deny each dangerous capability requested without privileged mode. One
# message per capability: a single-valued helper conflicted, and the
# evaluation failed, when two were requested.
deny contains msg if {
    some cap in input.container.capabilities.add
    dangerous_capabilities[cap]
    not input.container.privileged
    not input.container.allow_privileged
    msg := sprintf("dangerous capability %s requires explicit approval", [cap])
}

# Helper rule to check if privileged mode is explicitly allowed
privileged_allowed if {
    input.container.allow_privileged == true
}

privileged_allowed if {
    input.device_profile != null
    input.device_profile.allow_privileged == true
}

# Dangerous capabilities that require explicit approval
dangerous_capabilities := {
    "SYS_ADMIN",
    "SYS_PTRACE",
    "SYS_RAWIO",
    "SYS_MODULE",
    "NET_ADMIN",
    "NET_RAW",
    "DAC_OVERRIDE",
    "SETUID",
    "SETGID"
}
