# Run:  opa test coding/policies -v
# Drives every case in testdata/firewall/data.json (shared with the Python tests).

package nexus.firewall_test

import rego.v1

import data.nexus.firewall

cases := data.testdata.firewall.cases

result(c) := d if {
	d := firewall.decision with input as c.input
		with data.nexus.contracts as data.testdata.firewall.contracts
		with time.now_ns as c.now_unix * 1000000000
}

failures contains msg if {
	some c in cases
	d := result(c)
	[d.allow, d.reason] != [c.expect_allow, c.expect_reason]
	msg := sprintf("%s: got %v/%s want %v/%s", [c.name, d.allow, d.reason, c.expect_allow, c.expect_reason])
}

test_case_count if count(cases) >= 30

test_all_shared_cases if {
	print(failures)
	count(failures) == 0
}

test_default_deny_with_empty_input if {
	not firewall.allow with input as {}
}

test_default_deny_with_no_registry if {
	not firewall.allow with input as {
		"action": "billing",
		"source_namespace": "ENTITY_NAMESPACE_COMMERCIAL_1",
		"target_namespace": "ENTITY_NAMESPACE_NONPROFIT_1",
		"arm_length_vendor_contract_id": "VC-2026-001",
	}
		with data.nexus.contracts as {}
}
