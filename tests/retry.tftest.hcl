# The provider looks for a retry expression in every answer from Graph, one that worked included, and the
# answer to a create holds the rule. These pin that no words in a rule can send its create again.

mock_provider "msgraph" {}

variables {
  baseline_enabled = false

  custom_rules = {
    delayed-delete = {
      category     = "endpoint"
      display_name = "Delayed self-delete after a service unavailable error"
      frequency    = "PT1H"
      query        = "DeviceProcessEvents | where ProcessCommandLine has 'timeout /t 5' | project Timestamp, ReportId, DeviceId"
      alert = {
        severity        = "medium"
        mitre           = [{ tactic = "DefenseEvasion", techniques = ["T1070"] }]
        entity_mappings = { hosts = [{ device_id_column = "DeviceId" }] }
      }
    }
  }
}

run "the_words_of_a_rule_never_send_its_create_again" {
  command = plan

  assert {
    condition = length(msgraph_resource.detection_rules["delayed-delete"].retry.error_message_regex) == 5 && alltrue([
      for expression in msgraph_resource.detection_rules["delayed-delete"].retry.error_message_regex :
      length(regexall(expression, "POST https://graph.microsoft.com/beta/security/rules/detectionRules\nRESPONSE 201: 201 Created\nERROR CODE UNAVAILABLE\n${jsonencode(msgraph_resource.detection_rules["delayed-delete"].body)}")) == 0
    ])
    error_message = "None of the default expressions may fit an answer that worked, whatever words the rule holds."
  }

  assert {
    condition = alltrue([
      for message in ["Too many requests", "Service unavailable", "Internal server error", "The backend had a timeout", "Temporarily unavailable"] :
      length([
        for expression in msgraph_resource.detection_rules["delayed-delete"].retry.error_message_regex : expression
        if length(regexall(expression, "POST https://graph.microsoft.com/beta/security/rules/detectionRules\nRESPONSE 400: 400 Bad Request\nERROR CODE: BadRequest\n{ \"error\": { \"message\": \"${message}\" } }")) > 0
      ]) == 1
    ])
    error_message = "Each default expression should still fit the error it is there for."
  }

  assert {
    condition     = msgraph_resource_action.validate_queries["delayed-delete"].retry == msgraph_resource.detection_rules["delayed-delete"].retry
    error_message = "The query check should have the same retries as the rule."
  }
}

run "an_expression_that_names_the_response_is_used_as_it_is" {
  command = plan

  variables {
    retry_error_message_regex = ["(?s)^PATCH .*RESPONSE 404", "does not exist"]
  }

  assert {
    condition     = msgraph_resource.detection_rules["delayed-delete"].retry.error_message_regex == tolist(["(?s)^PATCH .*RESPONSE 404", "(?s)RESPONSE [45][0-9]{2}: .*(?:does not exist)"])
    error_message = "Only an expression that does not name the response should be tied to one that failed."
  }
}

run "null_means_no_expressions" {
  command = plan

  variables {
    retry_error_message_regex = null
  }

  assert {
    condition     = msgraph_resource.detection_rules["delayed-delete"].retry == null
    error_message = "Null should leave the retries to the provider."
  }
}

# The provider refuses an empty list, in an error that does not name the input.
run "an_empty_list_means_no_expressions" {
  command = plan

  variables {
    retry_error_message_regex = []
  }

  assert {
    condition     = msgraph_resource.detection_rules["delayed-delete"].retry == null
    error_message = "An empty list should count as one that was not given."
  }
}
