# This module's safe default for Defender XDR custom detection rules: a rule raises an alert and does nothing else.
# In an HCP Terraform or Terraform Enterprise policy set it checks every rule a plan writes to
# security/rules/detectionRules with msgraph_resource, whichever module or resource block it comes from.
policy {
  required_providers {
    msgraph = {
      source  = "Microsoft/msgraph"
      version = ">= 0.1.0, < 1.0.0"
    }
  }
}

resource_policy "msgraph_resource" "detection_rule_only_alerts" {
  enforcement_level = "advisory"

  # Graph takes the address in any case, with a slash in front or not.
  filter = core::startswith(core::lower(core::trimprefix(attrs.url, "/")), "security/rules/detectionrules")

  enforce {
    # Every kind of action is a list, which the module leaves out or sends empty when a rule does not use it.
    condition     = core::try(core::alltrue([for uses in attrs.body.detectionAction.automatedActions : core::try(core::length(uses) == 0, uses == null)]), true)
    error_message = "Give the rule no automatedActions, so that it cannot isolate a device, disable a user or delete mail by itself. Ignore this for a rule whose actions somebody has reviewed (allow_automated_actions in the Libre DevOps module)."
  }
}
