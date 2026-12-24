# The JSON schemas that editors and CI read say the same as the validator in locals.tf.

mock_provider "msgraph" {}

run "the_schemas_list_what_the_validator_allows" {
  command = plan

  variables {
    baseline_enabled = false
  }

  assert {
    condition     = sort(keys(jsondecode(file("schema/custom-detection.schema.json")).properties)) == sort(local.rule_top_keys)
    error_message = "The rule schema should list the attributes a rule may have."
  }

  assert {
    condition     = sort(keys(jsondecode(file("schema/custom-detection.schema.json")).properties.alert.properties)) == sort(local.alert_keys)
    error_message = "The rule schema should list the attributes an alert may have."
  }

  assert {
    condition = {
      for g, v in jsondecode(file("schema/custom-detection.schema.json")).properties.alert.properties.entity_mappings.properties :
      g => sort(keys(jsondecode(file("schema/custom-detection.schema.json"))["$defs"][basename(v.items["$ref"])].properties))
    } == { for g, columns in local.entity_mapping_keys : g => sort(columns) }
    error_message = "The rule schema should list every entity kind and its columns."
  }

  assert {
    condition = {
      for a, v in jsondecode(file("schema/custom-detection.schema.json")).properties.automated_actions.properties :
      a => sort(keys(jsondecode(file("schema/custom-detection.schema.json"))["$defs"][basename(v.items["$ref"])].properties))
    } == { for a, attributes in local.automated_action_keys : a => sort(attributes) }
    error_message = "The rule schema should list every response action and its attributes."
  }

  assert {
    condition     = sort(keys(jsondecode(file("schema/custom-detection.schema.json")).properties.incident.properties)) == sort(local.incident_keys)
    error_message = "The rule schema should list the attributes of an incident block."
  }

  assert {
    condition     = sort(keys(jsondecode(file("schema/custom-detection.schema.json")).properties.incident.properties.alert_grouping.properties)) == sort(local.alert_grouping_keys)
    error_message = "The rule schema should list the attributes of an alert_grouping block."
  }

  assert {
    condition     = sort(jsondecode(file("schema/custom-detection.schema.json")).properties.incident.properties.alert_grouping.properties.group_by_entities.items.enum) == sort(local.grouping_entities[*].key)
    error_message = "The rule schema should list what alerts can be grouped by."
  }

  assert {
    condition     = sort(jsondecode(file("schema/exclusions.schema.json"))["$defs"].exclusion.properties.kind.enum) == sort(keys(local.entity_mapping_keys))
    error_message = "The exclusions schema should list every entity kind."
  }

  # The list ldo, ldo-go and LibreDevOpsHelpers read exclusions by.
  assert {
    condition     = sort(jsondecode(file("tests/fixtures/shared/detection-exclusions.json")).kinds) == sort(keys(local.entity_mapping_keys))
    error_message = "The shared exclusion cases should list every entity kind."
  }

  # Each column and action name turned into Graph's own.
  assert {
    condition = alltrue(flatten([
      for g, columns in local.entity_mapping_keys : [
        for c in columns : can(regex("^[a-z][A-Za-z0-9]*Column$", lookup(local.camel_overrides, c, join("", [for i, p in split("_", c) : i == 0 ? p : title(p)]))))
      ]
    ])) && sort(keys(local.entity_mapping_keys)) == sort(keys(local.entity_mapping_graph_names)) && sort(keys(local.automated_action_keys)) == sort(keys(local.automated_action_graph_names))
    error_message = "Every entity kind, column and action should have a Graph name."
  }
}
