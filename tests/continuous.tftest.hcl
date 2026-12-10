# Plan-time tests of the limits a continuous (NRT) rule is held to, with a mocked msgraph provider.
# The words and the comment marker a continuous query may not use are looked for in the query's own
# text, not in the strings it compares with.

mock_provider "msgraph" {}

variables {
  baseline_enabled        = false
  remote_query_validation = false
}

run "words_inside_strings_are_not_the_query_s_own" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/continuous/strings"
  }

  assert {
    condition     = msgraph_resource.detection_rules["powershell-joins-a-download"].body.schedule.frequency == "PT0S"
    error_message = "A continuous rule that names join, union, externaldata or // only inside strings should deploy, continuously."
  }

  assert {
    condition     = msgraph_resource.detection_rules["powershell-joins-a-download"].body.queryCondition.queryText == yamldecode(file("tests/fixtures/continuous/strings/endpoint/powershell-joins-a-download.yaml")).query
    error_message = "The query should deploy as written: its strings are emptied only to check it."
  }
}

run "a_join_after_a_string_naming_one_is_still_refused" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/continuous/join"
  }

  expect_failures = [terraform_data.schema_guard]
}

run "a_comment_after_a_string_holding_the_marker_is_still_refused" {
  command = plan

  variables {
    custom_detections_dir = "tests/fixtures/continuous/comment"
  }

  expect_failures = [terraform_data.schema_guard]
}
