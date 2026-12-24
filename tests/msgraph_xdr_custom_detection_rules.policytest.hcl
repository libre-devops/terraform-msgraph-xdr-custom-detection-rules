policytest {
  targets = ["msgraph_xdr_custom_detection_rules.policy.hcl"]
}

# What the module builds when only the required inputs are given.
resource "msgraph_resource" "module_defaults" {
  attrs = {
    url = "security/rules/detectionRules"
    body = {
      id             = "failed-signin-burst-per-account"
      displayName    = "Failed sign-in burst against one account"
      status         = "enabled"
      queryCondition = { queryText = "IdentityLogonEvents | where ActionType == \"LogonFailed\"" }
      schedule       = { frequency = "PT1H" }
      detectionAction = {
        alertTemplate = {
          title    = "Failed sign-in burst against one account"
          severity = "medium"
        }
      }
    }
  }
}

resource "msgraph_resource" "isolates_devices" {
  expect_failure = true
  attrs = {
    url = "security/rules/detectionRules"
    body = {
      id     = "example"
      status = "enabled"
      detectionAction = {
        alertTemplate    = { title = "Example", severity = "medium" }
        automatedActions = { isolateDevices = [{ deviceIdColumn = "DeviceId", isolationType = "full" }] }
      }
    }
  }
}

# A rule that is switched off keeps its actions for the day somebody switches it on.
resource "msgraph_resource" "disabled_with_actions" {
  expect_failure = true
  attrs = {
    url = "security/rules/detectionRules"
    body = {
      id     = "example"
      status = "disabled"
      detectionAction = {
        alertTemplate    = { title = "Example", severity = "informational" }
        automatedActions = { softDeleteEmails = [{ networkMessageIdColumn = "NetworkMessageId", recipientColumn = "RecipientEmailAddress" }] }
      }
    }
  }
}

# Null is the same as leaving the actions out.
resource "msgraph_resource" "actions_null" {
  attrs = {
    url = "security/rules/detectionRules"
    body = {
      id = "example"
      detectionAction = {
        alertTemplate    = { title = "Example", severity = "medium" }
        automatedActions = null
      }
    }
  }
}

# Every action sent with an empty list, which is how an update takes an action off a rule.
resource "msgraph_resource" "actions_all_empty" {
  attrs = {
    url = "security/rules/detectionRules"
    body = {
      id = "example"
      detectionAction = {
        alertTemplate    = { title = "Example", severity = "medium" }
        automatedActions = { isolateDevices = [], disableUsers = [], hardDeleteEmails = null }
      }
    }
  }
}

resource "msgraph_resource" "one_action_among_empty_ones" {
  expect_failure = true
  attrs = {
    url = "security/rules/detectionRules"
    body = {
      id = "example"
      detectionAction = {
        alertTemplate    = { title = "Example", severity = "medium" }
        automatedActions = { isolateDevices = [], disableUsers = [{ accountSidColumn = "AccountSid" }], hardDeleteEmails = null }
      }
    }
  }
}

# Other Graph resources are left alone.
resource "msgraph_resource" "something_else" {
  attrs = {
    url  = "security/rules/example"
    body = { detectionAction = { automatedActions = { isolateDevices = [{ deviceIdColumn = "DeviceId" }] } } }
  }
}
