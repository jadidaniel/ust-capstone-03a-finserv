# Reference OPA/Rego version of policies/aml_policy.json.
# The runtime evaluator (app/guardrails/policy.py) implements the same rules in Python so the
# service has no OPA sidecar dependency; swap in `opa eval` if you run an OPA server.
package aml.tools

import rego.v1

default allow := false

# Role must be permitted for the tool
allow if {
    tool := data.tools[input.tool]
    input.principal.role in tool.roles
    not requires_human_approval
    within_limits
}

# Irreversible actions need an explicit human approval recorded in the request
allow if {
    tool := data.tools[input.tool]
    input.principal.role in tool.roles
    tool.hitl
    input.human_approval.approved == true
    input.human_approval.approver_role == "compliance_officer"
    within_limits
}

requires_human_approval if data.tools[input.tool].hitl

# Freeze exposure above the single-approver limit needs a second distinct approver
within_limits if {
    input.tool != "account.freeze"
}
within_limits if {
    input.tool == "account.freeze"
    input.exposure_usd <= data.limits.freeze_single_approver_max_usd
}
within_limits if {
    input.tool == "account.freeze"
    input.exposure_usd > data.limits.freeze_single_approver_max_usd
    count(input.human_approval.approvers) >= 2
}

deny_reason contains "never_automatic" if {
    input.tool in data.never_automatic
    not input.human_approval.approved
}
