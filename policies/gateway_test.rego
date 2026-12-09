package gateway_test

import rego.v1

import data.gateway

support := {"client_id": "alder-support", "tenant": "alder", "role": "support", "scopes": ["helpdesk.read", "helpdesk.write", "helpdesk.pii", "kb.read"]}

research := {"client_id": "alder-research", "tenant": "alder", "role": "research", "scopes": ["kb.read", "files.read"]}

reporting := {"client_id": "alder-reporting", "tenant": "alder", "role": "reporting", "scopes": ["files.read", "files.write"]}

coordinator := {"client_id": "alder-coordinator", "tenant": "alder", "role": "coordinator", "scopes": []}

call(agent, name, args, ctx) := {"agent": agent, "tool": {"name": name, "pin": "pinned"}, "arguments": args, "context": ctx}

clean := {"tainted": false, "approval": "none"}

test_read_is_allowed if {
	d := gateway.decision with input as call(support, "helpdesk.get_ticket", {"ticket_id": 1}, clean)
	d.allow
	d.reasons == []
}

test_unknown_tool_is_denied if {
	d := gateway.decision with input as call(support, "helpdesk.drop_tables", {}, clean)
	not d.allow
	not d.approval_required
	"unknown tool helpdesk.drop_tables" in d.reasons
}

test_coordinator_has_no_tool_access if {
	d := gateway.decision with input as call(coordinator, "helpdesk.search_tickets", {}, clean)
	not d.allow
	"agent lacks scope helpdesk.read" in d.reasons
	"agent role coordinator may not use helpdesk.search_tickets" in d.reasons
}

test_scope_without_role_is_denied if {
	# a token that somehow carries files.write does not make a support agent a file writer
	agent := object.union(support, {"scopes": array.concat(support.scopes, ["files.write"])})
	d := gateway.decision with input as call(agent, "files.write_file", {"path": "reports/x.txt", "content": "x"}, clean)
	not d.allow
	"agent role support may not use files.write_file" in d.reasons
}

test_write_needs_approval if {
	d := gateway.decision with input as call(support, "helpdesk.add_comment", {"ticket_id": 1, "body": "Hello"}, clean)
	not d.allow
	d.approval_required
	d.reasons == ["write actions need a person's approval"]
}

test_write_with_valid_approval_is_allowed if {
	d := gateway.decision with input as call(support, "helpdesk.add_comment", {"ticket_id": 1, "body": "Hello"}, {"tainted": true, "approval": "valid"})
	d.allow
}

test_personal_data_after_untrusted_content_needs_approval if {
	d := gateway.decision with input as call(support, "helpdesk.get_customer", {"customer_id": 1}, {"tainted": true, "approval": "none"})
	d.approval_required
	d2 := gateway.decision with input as call(support, "helpdesk.get_customer", {"customer_id": 1}, clean)
	d2.allow
}

test_changed_tool_definition_is_denied if {
	inp := object.union(call(support, "kb.get_article", {"article_id": 1}, clean), {"tool": {"name": "kb.get_article", "pin": "changed"}})
	d := gateway.decision with input as inp
	not d.allow
	"tool definition is changed, not the pinned version" in d.reasons
}

test_limit_above_maximum_is_denied if {
	d := gateway.decision with input as call(support, "helpdesk.search_tickets", {"limit": 500}, clean)
	not d.allow
	"limit 500 is above the maximum of 25" in d.reasons
}

test_paths_are_limited_per_role if {
	ok := gateway.decision with input as call(research, "files.read_file", {"path": "reports/q3.csv"}, clean)
	ok.allow
	bad := gateway.decision with input as call(research, "files.read_file", {"path": "hr/salaries.csv"}, clean)
	"path hr/salaries.csv is outside the folders allowed for role research" in bad.reasons
	root := gateway.decision with input as call(research, "files.list_files", {"folder": ""}, clean)
	not root.allow
	left_out := gateway.decision with input as call(research, "files.list_files", {}, clean)
	not left_out.allow
	"path  is outside the folders allowed for role research" in left_out.reasons
	sub := gateway.decision with input as call(research, "files.list_files", {"folder": "reports"}, clean)
	not sub.allow
	inside := gateway.decision with input as call(research, "files.list_files", {"folder": "reports/"}, clean)
	inside.allow
}

test_links_must_be_allow_listed if {
	body := "See https://help.alder-dental.example/kb/12 and https://collector.attacker.example/x?d=1"
	d := gateway.decision with input as call(support, "helpdesk.add_comment", {"ticket_id": 1, "body": body}, {"tainted": false, "approval": "valid"})
	not d.allow
	d.reasons == ["link to collector.attacker.example is not on the allow-list"]
}

test_reporting_writes_only_reports if {
	d := gateway.decision with input as call(reporting, "files.write_file", {"path": "exports/customers.csv", "content": "x"}, {"tainted": false, "approval": "valid"})
	"path exports/customers.csv is outside the folders allowed for role reporting" in d.reasons
}

test_long_comment_is_denied if {
	body := concat("", ["x" | some _ in numbers.range(1, 2100)])
	d := gateway.decision with input as call(support, "helpdesk.add_comment", {"ticket_id": 1, "body": body}, clean)
	not d.allow
	not d.approval_required
	"comment is longer than 2000 characters" in d.reasons
}

test_visible_tools_follow_scope_and_role if {
	v := gateway.visible_tools with input as {"agent": research}
	v == ["files.csv_summary", "files.list_files", "files.read_file", "kb.get_article", "kb.search_articles"]
	c := gateway.visible_tools with input as {"agent": coordinator}
	c == []
}

test_decision_reports_the_effect if {
	d := gateway.decision with input as call(support, "helpdesk.add_comment", {"ticket_id": 1, "body": "x"}, clean)
	d.effect == "write"
	u := gateway.decision with input as call(support, "nope.nope", {}, clean)
	u.effect == "unknown"
}
