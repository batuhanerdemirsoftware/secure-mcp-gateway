# OPA's own API: the gateway may only ask for decisions (and the health check may look).
# Without this, anyone on the policy network could PUT a new policy or new data into memory.
package system.authz

import rego.v1

default allow := false

allow if {
	input.method == "POST"
	input.path in [["v1", "data", "gateway", "decision"], ["v1", "data", "gateway", "visible_tools"]]
}

allow if {
	input.method == "GET"
	input.path == ["health"]
}
