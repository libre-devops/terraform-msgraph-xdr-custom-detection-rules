# The warning about Graph's hourly limit: it goes by the number of rules in the state, baseline
# included, and is a failure in terraform test, so expect_failures is what shows that it warned.

mock_provider "msgraph" {}

variables {
  # 24 rules, which with the baseline's six make the 30 the default allows.
  custom_rules = {
    for n in range(24) : "generated-${n}" => {
      display_name = "Generated ${n}"
      frequency    = "PT24H"
      query        = "DeviceProcessEvents | where FileName == \"never-${n}.exe\" | project Timestamp, ReportId, DeviceId"
      alert = {
        severity        = "low"
        mitre           = [{ tactic = "Execution", techniques = ["T1059"] }]
        entity_mappings = { hosts = [{ device_id_column = "DeviceId" }] }
      }
    }
  }
}

run "thirty_rules_do_not_warn" {
  command = plan

  assert {
    condition     = length(msgraph_resource.detection_rules) == 30
    error_message = "The fixture should be 24 rules and the six of the baseline."
  }
}

run "one_rule_over_warns" {
  command = plan

  variables {
    rule_count_warning = 29
  }

  expect_failures = [check.rules_per_state]
}

run "a_dropped_baseline_rule_is_not_counted" {
  command = plan

  variables {
    rule_count_warning = 29
    baseline_overrides = { lsass-memory-dump-tooling = { enabled = false } }
  }
}

run "null_turns_the_warning_off" {
  command = plan

  variables {
    rule_count_warning = null
    id_prefix          = "large-"
  }
}

run "a_number_below_one_is_refused" {
  command = plan

  variables {
    rule_count_warning = 0
  }

  expect_failures = [var.rule_count_warning]
}
