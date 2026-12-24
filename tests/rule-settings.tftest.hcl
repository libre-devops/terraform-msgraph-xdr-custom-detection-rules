# Plan-time tests of lookback, event grouping, the incident block and the workspace: what Graph is
# sent for them, and one run for each mistake that has to fail the plan. Graph answers 200 to several
# of these mistakes in an update and keeps the old rule, so nothing after the plan would say so.

mock_provider "msgraph" {}

variables {
  baseline_enabled        = false
  remote_query_validation = false

  # Not an input of the module: a rule every run adds to.
  rule = {
    display_name = "Rule"
    frequency    = "PT1H"
    query        = "DeviceProcessEvents | where FileName == \"never.exe\" | project Timestamp, ReportId, DeviceId, AccountSid, FileName"
    alert = {
      severity        = "low"
      mitre           = [{ tactic = "Execution", techniques = ["T1059"] }]
      custom_details  = { File = "FileName", Sid = "AccountSid" }
      entity_mappings = { hosts = [{ device_id_column = "DeviceId" }], accounts = [{ sid_column = "AccountSid" }], registry_keys = [{ key_column = "FileName" }] }
    }
  }
}

run "the_settings_are_sent_as_graph_spells_them" {
  command = plan

  variables {
    custom_rules = {
      rule = merge(var.rule, {
        lookback                    = "pt168h"
        log_analytics_workspace_ids = ["11111111-1111-1111-1111-111111111111"]
        alert                       = merge(var.rule.alert, { event_grouping_kind = "single_alert" })
        incident = {
          is_excluded_from_incident_correlation = true
          alert_grouping = {
            lookback_duration      = "PT90M"
            matching_method        = "Selected"
            group_by_entities      = ["hosts", "Accounts"]
            group_by_alert_fields  = ["severity", "display_name"]
            group_by_custom_fields = ["Sid", "File"]
          }
        }
      })
    }
  }

  assert {
    condition     = msgraph_resource.detection_rules["rule"].body.schedule == { frequency = "PT1H", lookback = "P7D" }
    error_message = "A lookback should be sent the way Graph reads it back, or every plan would show a change."
  }

  assert {
    condition     = msgraph_resource.detection_rules["rule"].body.detectionAction.alertTemplate.eventGroupingKind == "singleAlert"
    error_message = "event_grouping_kind should be found whatever its case and separators."
  }

  assert {
    condition = msgraph_resource.detection_rules["rule"].body.detectionAction.incidentConfiguration == {
      isExcludedFromIncidentCorrelation = true
      alertGroupingConfiguration = {
        isEnabled = true, lookbackDuration = "PT1H30M", matchingMethod = "selected", groupByEntities = "user,machine", groupByAlertFields = "displayName,severity", groupByCustomFields = ["Sid", "File"]
      }
    }
    error_message = "An alert_grouping block should turn grouping on, its entities and fields in the order Graph returns them."
  }

  assert {
    condition     = msgraph_resource.detection_rules["rule"].body.detectionAction.organizationalScope.logAnalyticsWorkspaceIds[0] == "11111111-1111-1111-1111-111111111111" && length(msgraph_resource.detection_rules["rule"].body.detectionAction.organizationalScope.deviceGroups) == 0
    error_message = "The workspace should be sent beside the device groups."
  }
}

run "grouping_can_be_kept_but_switched_off" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { is_enabled = false, matching_method = "rule_only" } } }) }
  }

  assert {
    condition     = msgraph_resource.detection_rules["rule"].body.detectionAction.incidentConfiguration.alertGroupingConfiguration.isEnabled == false && msgraph_resource.detection_rules["rule"].body.detectionAction.incidentConfiguration.alertGroupingConfiguration.matchingMethod == "ruleOnly"
    error_message = "is_enabled = false should keep the choices and switch the grouping off."
  }
}

run "a_baseline_rule_takes_another_lookback" {
  command = plan

  variables {
    baseline_enabled   = true
    baseline_overrides = { lsass-memory-dump-tooling = { frequency = "PT3H", lookback = "P2D" } }
  }

  assert {
    condition     = msgraph_resource.detection_rules["lsass-memory-dump-tooling"].body.schedule == { frequency = "PT3H", lookback = "P2D" }
    error_message = "baseline_overrides should set a baseline rule's lookback with its frequency."
  }
}

# The limits themselves are allowed: a lookback as long as the frequency or of 30 days, and alerts
# grouped over five minutes or seven days.
run "the_limits_are_allowed" {
  command = plan

  variables {
    custom_rules = {
      shortest = merge(var.rule, { frequency = "PT24H", lookback = "P1D", incident = { alert_grouping = { lookback_duration = "PT5M" } } })
      longest  = merge(var.rule, { lookback = "P30D", incident = { alert_grouping = { lookback_duration = "P7D" } } })
    }
  }

  assert {
    condition     = [for k in ["longest", "shortest"] : msgraph_resource.detection_rules[k].body.schedule.lookback] == ["P30D", "P1D"]
    error_message = "A lookback of 30 days, and one as long as the frequency, should pass."
  }
}

# ---- mistakes, each of which fails the plan ----

run "a_lookback_that_is_no_duration" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { lookback = "4 hours" }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_lookback_in_weeks" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { lookback = "P1W" }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_lookback_without_a_number" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { lookback = "PT" }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_lookback_over_30_days" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { lookback = "P31D" }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_lookback_shorter_than_the_frequency" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { frequency = "PT24H", lookback = "PT23H" }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_lookback_on_a_continuous_rule" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { frequency = "PT0S", lookback = "PT4H" }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_unknown_event_grouping" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { alert = merge(var.rule.alert, { event_grouping_kind = "perEvent" }) }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "one_alert_for_a_continuous_rule" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { frequency = "PT0S", alert = merge(var.rule.alert, { event_grouping_kind = "singleAlert" }) }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "workspaces_that_are_no_list" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { log_analytics_workspace_ids = "11111111-1111-1111-1111-111111111111" }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_workspace_by_name" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { log_analytics_workspace_ids = ["my-workspace"] }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "two_workspaces" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { log_analytics_workspace_ids = ["11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"] }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_incident_that_is_no_mapping" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = "none" }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_unknown_incident_attribute" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { excluded = true } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_exclusion_that_is_no_boolean" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { is_excluded_from_incident_correlation = "maybe" } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_grouping_that_is_no_mapping" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = "on" } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_unknown_grouping_attribute" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { enabled = true } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_grouping_switch_that_is_no_boolean" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { is_enabled = "maybe" } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "grouping_over_less_than_five_minutes" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { lookback_duration = "PT4M" } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "grouping_over_more_than_seven_days" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { lookback_duration = "P7DT1M" } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_unknown_matching_method" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { matching_method = "some" } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "entities_that_are_no_list" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { matching_method = "selected", group_by_alert_fields = ["severity"], group_by_entities = "hosts" } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_entity_the_rule_does_not_map" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { matching_method = "selected", group_by_entities = ["ips"] } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_entity_alerts_cannot_be_grouped_by" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { matching_method = "selected", group_by_entities = ["registry_keys"] } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "an_unknown_alert_field" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { matching_method = "selected", group_by_alert_fields = ["title"] } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_detail_the_rule_does_not_have" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { matching_method = "selected", group_by_custom_fields = ["Nope"] } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "selected_with_nothing_chosen" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { matching_method = "selected" } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_choice_without_selected" {
  command = plan

  variables {
    custom_rules = { rule = merge(var.rule, { incident = { alert_grouping = { group_by_entities = ["hosts"] } } }) }
  }

  expect_failures = [terraform_data.schema_guard]
}
