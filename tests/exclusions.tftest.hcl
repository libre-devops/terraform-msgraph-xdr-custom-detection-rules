# Plan-time tests of exclusions and rule metadata with a mocked msgraph provider. The shared cases
# (shared-exclusions.tftest.hcl) pin the line each rule deploys; these pin reading exclusions from
# files, the problems that fail a plan, the warnings, and metadata staying out of the Graph body.

mock_provider "msgraph" {}

variables {
  baseline_enabled        = false
  remote_query_validation = false
}

run "exclusions_from_a_directory" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/valid"
    exclusions_dir        = "tests/fixtures/exclusions/valid"
    as_of                 = "2027-01-15"
  }

  # The retired account's exclusion lapsed on 2026-12-31.
  expect_failures = [check.exclusions_in_force]

  assert {
    condition     = endswith(msgraph_resource.detection_rules["simple-signin-rule"].body.queryCondition.queryText, "| project Timestamp, ReportId, AccountUpn, IPAddress\n| where tolower(tostring(AccountUpn)) !in (@\"svc-sync@contoso.com\")")
    error_message = "The exclusion in force should end the rule's query with one where, its value lowercased."
  }

  assert {
    condition     = output.exclusions.expired == ["tests/fixtures/exclusions/valid/service-accounts.yaml: exclusions[1] (expired 2026-12-31)"]
    error_message = "An exclusion past its date should be reported, not applied; yamldecode's RFC 3339 date should read as its day."
  }
}

run "exclusions_before_either_lapses" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/valid"
    exclusions_dir        = "tests/fixtures/exclusions/valid"
    as_of                 = "2026-06-01"
  }

  assert {
    condition     = endswith(output.exclusions.applied["simple-signin-rule"], "!in (@\"retired-svc@contoso.com\", @\"svc-sync@contoso.com\")")
    error_message = "Both exclusions apply to the AccountUpn column before either lapses, merged into one test."
  }

  assert {
    condition     = length(output.exclusions.expired) == 0
    error_message = "Nothing has lapsed yet."
  }
}

run "exclusions_in_hcl" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/valid"
    as_of                 = "2027-01-15"
    exclusions = [
      { kind = "ips", values = ["10.0.0.5"], rules = ["simple-signin-rule"], reason = "The VPN concentrator.", expires = "2027-06-30" },
    ]
  }

  assert {
    condition     = output.exclusions.applied["simple-signin-rule"] == "| where tolower(tostring(IPAddress)) !in (@\"10.0.0.5\")"
    error_message = "An exclusion written in HCL should apply as one from a file does."
  }
}

run "no_exclusions_leave_the_query_alone" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/valid"
  }

  assert {
    condition     = msgraph_resource.detection_rules["simple-signin-rule"].body.queryCondition.queryText == yamldecode(file("tests/fixtures/valid/identity/simple-signin-rule.yaml")).query
    error_message = "With no exclusions, a rule's query should deploy exactly as written, its last line break kept."
  }

  assert {
    condition     = length(output.exclusions.applied) == 0
    error_message = "No rule should be tuned."
  }
}

run "values_yaml_reads_as_something_else_fail_the_plan" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/valid"
    exclusions_dir        = "tests/fixtures/exclusions/not-text"
    as_of                 = "2027-01-15"
  }

  expect_failures = [terraform_data.schema_guard]
}

run "exclusion_mistakes_fail_the_plan" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/valid"
    exclusions_dir        = "tests/fixtures/exclusions/invalid"
    as_of                 = "2027-01-15"
  }

  expect_failures = [terraform_data.schema_guard]
}

run "metadata_stays_out_of_the_graph_body" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/metadata"
    as_of                 = "2027-01-15"
  }

  assert {
    condition     = !contains(keys(msgraph_resource.detection_rules["signin-with-metadata"].body), "metadata")
    error_message = "metadata is the analyst's record of a rule and must never be sent to Graph."
  }

  assert {
    condition     = output.rules["signin-with-metadata"].metadata.owner == "Identity team" && output.rules["signin-with-metadata"].metadata.tuned_by == "an attribute of the organisation's own"
    error_message = "The rules output should carry the metadata block, attributes of the organisation's own included."
  }
}

run "a_rule_past_its_review_date_is_warned_of" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/metadata"
    as_of                 = "2027-07-01"
  }

  expect_failures = [check.rules_reviewed]
}

run "metadata_of_the_wrong_shape_fails_the_plan" {
  command = plan

  variables {
    custom_rules = {
      "bad-metadata" = {
        display_name = "Bad metadata"
        frequency    = "PT1H"
        query        = "DeviceEvents\n| project Timestamp, ReportId, DeviceId, DeviceName"
        alert        = { severity = "low", entity_mappings = { hosts = [{ device_id_column = "DeviceId" }] } }
        metadata     = { review_by = "soon", references = "not a list" }
      }
    }
  }

  expect_failures = [terraform_data.schema_guard]
}
