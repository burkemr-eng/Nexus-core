# Task 8: Entity & Legal Firewall (CP-21 / CP-23). Fail-closed.
#
# Query:  data.nexus.firewall.decision  ->  {"allow": bool, "reason": string}
# Input:  {"action", "source_namespace", "target_namespace",
#          "arm_length_vendor_contract_id" (required for any cross-namespace flow)}
# Data:   data.nexus.contracts[<id>]  (registry written only through the CP-05 gate)
#
# Same namespace -> allowed. ANY cross-namespace flow (commercial<->nonprofit, and
# also between two commercial or two nonprofit entities) needs an active,
# FMV-verified, two-party CP-05-signed contract covering exactly those two
# parties and this action, within its validity window.
#
# Reasons are evaluated in a fixed order; the Python reference
# (nexus_policy/firewall_ref.py) mirrors this order and shares test cases.

package nexus.firewall

import rego.v1

valid_namespaces := {
	"ENTITY_NAMESPACE_COMMERCIAL_1", "ENTITY_NAMESPACE_COMMERCIAL_2",
	"ENTITY_NAMESPACE_COMMERCIAL_3", "ENTITY_NAMESPACE_COMMERCIAL_4",
	"ENTITY_NAMESPACE_NONPROFIT_1", "ENTITY_NAMESPACE_NONPROFIT_2",
}

valid_actions := {"read", "write", "billing", "inference_route", "transfer"}

required_roles := {"ROLE_SYSTEM_OPERATOR", "ROLE_COMPLIANCE_REVIEWER"}

default allow := false

allow if reason in {"SAME_NAMESPACE", "CONTRACT_OK"}

decision := {"allow": allow, "reason": reason}

# ---------------------------------------------------------------- helpers --

input_ok if {
	is_object(input)
	input.action in valid_actions
	input.source_namespace in valid_namespaces
	input.target_namespace in valid_namespaces
}

same_namespace if input.source_namespace == input.target_namespace

contract_id := id if {
	id := input.arm_length_vendor_contract_id
	is_string(id)
	id != ""
}

contract := data.nexus.contracts[contract_id]

now_unix := time.now_ns() / 1000000000

parties_match if {
	is_array(contract.parties)
	count(contract.parties) == 2
	{p | some p in contract.parties} == {input.source_namespace, input.target_namespace}
}

action_covered if input.action in contract.allowed_actions

within_validity if {
	is_number(contract.valid_from_unix) # Rego orders mixed types; a string would compare > any number
	is_number(contract.valid_until_unix)
	contract.valid_from_unix <= now_unix
	now_unix < contract.valid_until_unix
}

signoffs_complete if {
	roles := {s.role | some s in contract.cp05_signoffs}
	count(required_roles - roles) == 0
	signers := {s.signer | some s in contract.cp05_signoffs; s.role in required_roles}
	count(signers) >= 2 # two distinct humans
}

# ----------------------------------------------------- ordered decision ----

default reason := "INVALID_INPUT"

reason := r if {
	input_ok
	r := _reason
}

_reason := "SAME_NAMESPACE" if {
	same_namespace
} else := "MISSING_CONTRACT_ID" if {
	not contract_id
} else := "CONTRACT_NOT_FOUND" if {
	not contract
} else := "CONTRACT_INACTIVE" if {
	not contract.status == "active" # missing status must not fall through
} else := "FMV_NOT_VERIFIED" if {
	not contract.fmv_verified == true # only boolean true counts
} else := "PARTIES_MISMATCH" if {
	not parties_match
} else := "ACTION_NOT_COVERED" if {
	not action_covered
} else := "OUTSIDE_VALIDITY" if {
	not within_validity
} else := "CP05_SIGNOFF_INCOMPLETE" if {
	not signoffs_complete
} else := "CONTRACT_OK"
