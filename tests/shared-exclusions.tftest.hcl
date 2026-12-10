# The shared exclusion cases: tests/fixtures/shared/detection-exclusions.json is copied from
# libre-devops-helpers (ldo), whose `ldo xdr detections test --exclusions` runs the same line on a
# rule's test cases, and each case's rules are written out as files under shared/exclusions/ (JSON,
# which yamldecode reads as YAML). Each run plans one case on the day it gives and checks every
# rule deploys the query the case expects, so the two projects apply exclusions alike. Generated:
# do not edit by hand; rewrite with `just shared-fixtures` after copying a new version of the file.

mock_provider "msgraph" {}

variables {
  baseline_enabled        = false
  remote_query_validation = false
}

run "an_account_on_every_column_it_maps" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/an-account-on-every-column-it-maps"
    exclusions            = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[0].exclusions
    as_of                 = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[0].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[0].queries)
    error_message = "Each rule should deploy the query the shared case an-account-on-every-column-it-maps gives."
  }

  assert {
    condition     = jsonencode(yamldecode(file("${var.custom_detections_dir}/identity/group-added.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[0].rules[0].rule)
    error_message = "The rule files written for the shared case an-account-on-every-column-it-maps should hold its rules: rewrite them with just shared-fixtures."
  }
}

run "narrowed_to_a_column" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/narrowed-to-a-column"
    exclusions            = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[1].exclusions
    as_of                 = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[1].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[1].queries)
    error_message = "Each rule should deploy the query the shared case narrowed-to-a-column gives."
  }

  assert {
    condition     = jsonencode(yamldecode(file("${var.custom_detections_dir}/identity/group-added.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[1].rules[0].rule)
    error_message = "The rule files written for the shared case narrowed-to-a-column should hold its rules: rewrite them with just shared-fixtures."
  }
}

run "every_rule_that_maps_the_kind" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/every-rule-that-maps-the-kind"
    exclusions            = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[2].exclusions
    as_of                 = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[2].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[2].queries)
    error_message = "Each rule should deploy the query the shared case every-rule-that-maps-the-kind gives."
  }

  assert {
    condition     = jsonencode(yamldecode(file("${var.custom_detections_dir}/endpoint/psexec.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[2].rules[0].rule) && jsonencode(yamldecode(file("${var.custom_detections_dir}/network/rdp.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[2].rules[1].rule) && jsonencode(yamldecode(file("${var.custom_detections_dir}/identity/group-added.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[2].rules[2].rule)
    error_message = "The rule files written for the shared case every-rule-that-maps-the-kind should hold its rules: rewrite them with just shared-fixtures."
  }
}

run "named_by_id_or_file_name" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/named-by-id-or-file-name"
    exclusions            = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[3].exclusions
    as_of                 = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[3].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[3].queries)
    error_message = "Each rule should deploy the query the shared case named-by-id-or-file-name gives."
  }

  assert {
    condition     = jsonencode(yamldecode(file("${var.custom_detections_dir}/endpoint/psexec.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[3].rules[0].rule) && jsonencode(yamldecode(file("${var.custom_detections_dir}/network/rdp.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[3].rules[1].rule)
    error_message = "The rule files written for the shared case named-by-id-or-file-name should hold its rules: rewrite them with just shared-fixtures."
  }
}

run "values_merged_by_column" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/values-merged-by-column"
    exclusions            = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[4].exclusions
    as_of                 = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[4].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[4].queries)
    error_message = "Each rule should deploy the query the shared case values-merged-by-column gives."
  }

  assert {
    condition     = jsonencode(yamldecode(file("${var.custom_detections_dir}/endpoint/psexec.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[4].rules[0].rule)
    error_message = "The rule files written for the shared case values-merged-by-column should hold its rules: rewrite them with just shared-fixtures."
  }
}

run "in_force_to_the_end_of_its_day" {
  command = plan

  expect_failures = [check.exclusions_in_force]

  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/in-force-to-the-end-of-its-day"
    exclusions            = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[5].exclusions
    as_of                 = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[5].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[5].queries)
    error_message = "Each rule should deploy the query the shared case in-force-to-the-end-of-its-day gives."
  }

  assert {
    condition     = jsonencode(yamldecode(file("${var.custom_detections_dir}/network/rdp.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[5].rules[0].rule)
    error_message = "The rule files written for the shared case in-force-to-the-end-of-its-day should hold its rules: rewrite them with just shared-fixtures."
  }
}

run "a_rule_nothing_applies_to_is_unchanged" {
  command = plan

  expect_failures = [check.exclusions_in_force]

  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/a-rule-nothing-applies-to-is-unchanged"
    exclusions            = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[6].exclusions
    as_of                 = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[6].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[6].queries)
    error_message = "Each rule should deploy the query the shared case a-rule-nothing-applies-to-is-unchanged gives."
  }

  assert {
    condition     = jsonencode(yamldecode(file("${var.custom_detections_dir}/email/phish.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[6].rules[0].rule) && jsonencode(yamldecode(file("${var.custom_detections_dir}/identity/group-added.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[6].rules[1].rule)
    error_message = "The rule files written for the shared case a-rule-nothing-applies-to-is-unchanged should hold its rules: rewrite them with just shared-fixtures."
  }
}

run "trailing_space_is_trimmed_first" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/trailing-space-is-trimmed-first"
    exclusions            = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[7].exclusions
    as_of                 = jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[7].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[7].queries)
    error_message = "Each rule should deploy the query the shared case trailing-space-is-trimmed-first gives."
  }

  assert {
    condition     = jsonencode(yamldecode(file("${var.custom_detections_dir}/network/rdp.yaml"))) == jsonencode(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).cases[7].rules[0].rule)
    error_message = "The rule files written for the shared case trailing-space-is-trimmed-first should hold its rules: rewrite them with just shared-fixtures."
  }
}
