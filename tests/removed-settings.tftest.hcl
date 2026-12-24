# Plan-time tests of what a rule sends for the settings it does not give. Graph keeps whatever an
# update leaves out, so each of these has to be in the body: one that is not would live on in
# Defender after it was taken out of the rule.

mock_provider "msgraph" {}

variables {
  baseline_enabled        = false
  remote_query_validation = false
  allow_automated_actions = true

  # Not an input of the module: the least a rule can have, which each run adds to.
  plain = {
    display_name = "Plain"
    frequency    = "PT1H"
    query        = "DeviceProcessEvents | where FileName == \"never.exe\" | project Timestamp, ReportId, DeviceId, AccountSid, FileName"
    alert = {
      severity        = "low"
      mitre           = [{ tactic = "Execution", techniques = ["T1059"] }]
      entity_mappings = { hosts = [{ device_id_column = "DeviceId" }] }
    }
  }
}

run "what_a_rule_leaves_out_is_sent_as_its_default" {
  command = plan

  variables {
    custom_rules = { plain = var.plain }
  }

  assert {
    condition     = msgraph_resource.detection_rules["plain"].body.description == "" && msgraph_resource.detection_rules["plain"].body.detectionAction.alertTemplate.recommendedActions == ""
    error_message = "A description and recommended actions the rule does not give should be sent empty, which clears them."
  }

  assert {
    condition = msgraph_resource.detection_rules["plain"].body.detectionAction.automatedActions == {
      allowFiles            = [], blockFiles = [], disableUsers = [], forceUserPasswordResets = [], hardDeleteEmails = []
      isolateDevices        = [], markUsersAsCompromised = [], moveEmailsToDeletedItems = [], moveEmailsToInbox = [], moveEmailsToJunk = []
      restrictAppExecutions = [], runAntivirusScans = [], softDeleteEmails = [], stopAndQuarantineFiles = []
    }
    error_message = "Every response action should be sent empty, but for the two Microsoft is removing from the API."
  }

  assert {
    condition     = msgraph_resource.detection_rules["plain"].body.detectionAction.organizationalScope == { deviceGroups = [] }
    error_message = "No device groups should be sent as an empty list, and a workspace not at all."
  }

  assert {
    condition     = msgraph_resource.detection_rules["plain"].body.detectionAction.alertTemplate.eventGroupingKind == "alertPerEvent"
    error_message = "Alerts should be one for each event unless the rule says otherwise."
  }

  assert {
    condition = msgraph_resource.detection_rules["plain"].body.detectionAction.incidentConfiguration == {
      isExcludedFromIncidentCorrelation = false
      alertGroupingConfiguration = {
        isEnabled = false, lookbackDuration = "PT5H", matchingMethod = "allEntities", groupByEntities = "none", groupByAlertFields = "none", groupByCustomFields = []
      }
    }
    error_message = "Incident correlation should be on and alert grouping off unless the rule says otherwise."
  }

  assert {
    condition     = !can(msgraph_resource.detection_rules["plain"].body.detectionAction.alertTemplate.customDetails)
    error_message = "Custom details cannot be cleared by an update, so none are sent when the rule has none."
  }
}

run "the_lookback_follows_the_frequency" {
  command = plan

  variables {
    allowed_frequencies = ["PT0S", "PT30M", "PT1H", "PT3H", "PT12H", "PT24H", "P1D"]
    custom_rules = {
      for f in ["PT0S", "PT30M", "PT1H", "PT3H", "PT12H", "PT24H", "P1D"] : "every-${f}" => merge(var.plain, { frequency = f })
    }
  }

  assert {
    condition = { for k, r in msgraph_resource.detection_rules : k => r.body.schedule } == {
      every-PT0S  = { frequency = "PT0S" }
      every-PT30M = { frequency = "PT30M" }
      every-PT1H  = { frequency = "PT1H", lookback = "PT4H" }
      every-PT3H  = { frequency = "PT3H", lookback = "PT12H" }
      every-PT12H = { frequency = "PT12H", lookback = "P2D" }
      every-PT24H = { frequency = "P1D", lookback = "P30D" }
      every-P1D   = { frequency = "P1D", lookback = "P30D" }
    }
    error_message = "Each frequency should be sent with the lookback Graph gives it, and a day as P1D: Graph reads PT24H back that way, and the plan would show a change every time."
  }
}

# The provider sends nothing when an update only takes a name out of a block, so the names go along.
run "the_names_of_a_rule_s_settings_go_along" {
  command = plan

  variables {
    custom_rules = {
      plain = var.plain
      more = merge(var.plain, {
        alert             = merge(var.plain.alert, { custom_details = { File = "FileName" }, entity_mappings = { hosts = [{ device_id_column = "DeviceId" }], accounts = [{ sid_column = "AccountSid" }] } })
        automated_actions = { run_antivirus_scans = [{ device_id_column = "DeviceId" }] }
      })
    }
  }

  assert {
    condition     = msgraph_resource.detection_rules["plain"].body.detectionAction["@libredevops.settings"] == "hosts" && msgraph_resource.detection_rules["more"].body.detectionAction["@libredevops.settings"] == "File, accounts, hosts, runAntivirusScans"
    error_message = "The body should name each custom detail, entity group and action the rule has, so that taking one out changes it."
  }

  assert {
    condition     = length(msgraph_resource.detection_rules["more"].body.detectionAction.automatedActions.runAntivirusScans) == 1 && msgraph_resource.detection_rules["more"].body.detectionAction.automatedActions.isolateDevices == []
    error_message = "An action the rule has should be sent, beside the empty ones it does not."
  }
}

# What Graph cannot clear: in Defender, each of these rules has a tactic and a detail.
run "a_rule_that_kept_a_setting_is_named" {
  variables {
    custom_rules = {
      gives-both       = merge(var.plain, { alert = merge(var.plain.alert, { custom_details = { File = "FileName" } }) })
      gives-no-details = var.plain
      gives-no-mitre   = merge(var.plain, { alert = { severity = "low", custom_details = { File = "FileName" }, entity_mappings = var.plain.alert.entity_mappings } })
    }
  }

  override_resource {
    target = msgraph_resource.detection_rules
    values = { output = { id = "x", display_name = "x", status = "enabled", custom_details = { File = "FileName" }, tactics = [{ tactic = "Execution" }] } }
  }

  expect_failures = [check.rules_declare_mitre]

  assert {
    condition     = output.rules_to_replace == tolist(["gives-no-details", "gives-no-mitre"])
    error_message = "A rule whose file no longer gives its custom details, or its MITRE mapping, should be named, and no other."
  }
}
