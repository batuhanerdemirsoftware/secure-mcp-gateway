# Gateway policy: one decision per tool call. Default deny; every denial and every approval
# requirement carries a human-readable reason, which the gateway returns and audits.
package gateway

import rego.v1

tool := data.gateway.tools[input.tool.name]

role := data.gateway.roles[input.agent.role]

# ---------------------------------------------------------------- hard denials
deny contains sprintf("unknown tool %s", [input.tool.name]) if not data.gateway.tools[input.tool.name]

deny contains sprintf("tool definition is %s, not the pinned version", [input.tool.pin]) if {
	input.tool.pin != "pinned"
}

deny contains sprintf("agent lacks scope %s", [tool.scope]) if {
	not tool.scope in input.agent.scopes
}

deny contains sprintf("agent role %s may not use %s", [input.agent.role, input.tool.name]) if {
	tool
	not input.tool.name in role.tools
}

deny contains sprintf("limit %v is above the maximum of %v", [input.arguments.limit, data.gateway.limits.max_limit]) if {
	input.arguments.limit > data.gateway.limits.max_limit
}

# Each files tool's path argument; a left-out folder means the tenant root, so it is checked as "".
path_arg := "folder" if input.tool.name == "files.list_files"

else := "path"

deny contains sprintf("path %s is outside the folders allowed for role %s", [path, input.agent.role]) if {
	tool.server == "files"
	path := object.get(input.arguments, path_arg, "")
	not path_allowed(path)
}

deny contains sprintf("comment is longer than %v characters", [data.gateway.limits.max_comment_chars]) if {
	count(input.arguments.body) > data.gateway.limits.max_comment_chars
}

deny contains sprintf("link to %s is not on the allow-list", [host]) if {
	some field in ["body", "content"]
	text := input.arguments[field]
	some m in regex.find_all_string_submatch_n(`(?i)https?://([^/\s"'<>)]+)`, text, -1)
	host := lower(m[1])
	not host in data.gateway.link_allowlist
}

path_allowed(path) if {
	clean := trim_left(path, "/")
	some prefix in role.path_prefixes
	startswith(clean, prefix)
}

path_allowed(_) if {
	role.path_prefixes == ["*"]
}

# ---------------------------------------------------------------- human approval
needs_approval contains "write actions need a person's approval" if {
	tool.effect == "write"
	input.context.approval != "valid"
}

needs_approval contains "personal data after untrusted content needs a person's approval" if {
	tool.personal_data
	input.context.tainted
	input.context.approval != "valid"
}

# ---------------------------------------------------------------- the decision
default no_denials := false

no_denials if count(deny) == 0

default allow := false

allow if {
	no_denials
	count(needs_approval) == 0
}

default approval_required := false

approval_required if {
	no_denials
	count(needs_approval) > 0
}

default effect := "unknown"

effect := tool.effect

decision := {
	"effect": effect,
	"allow": allow,
	"approval_required": approval_required,
	"reasons": array.concat(sort([r | some r in deny]), sort([r | some r in needs_approval])),
}

# ---------------------------------------------------------------- least visibility
# Agents only see the tools they could ever be allowed to call.
visible_tools := sort([name |
	some name, t in data.gateway.tools
	t.scope in input.agent.scopes
	name in data.gateway.roles[input.agent.role].tools
])
