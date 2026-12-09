package system.authz_test

import rego.v1

import data.system.authz

test_decisions_and_health_are_allowed if {
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "gateway", "decision"]}
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "gateway", "visible_tools"]}
	authz.allow with input as {"method": "GET", "path": ["health"]}
}

test_changing_or_reading_the_policy_is_refused if {
	not authz.allow with input as {"method": "PUT", "path": ["v1", "policies", "gateway"]}
	not authz.allow with input as {"method": "PUT", "path": ["v1", "data", "gateway", "roles"]}
	not authz.allow with input as {"method": "GET", "path": ["v1", "data"]}
	not authz.allow with input as {"method": "POST", "path": ["v1", "data", "system", "authz", "allow"]}
}
