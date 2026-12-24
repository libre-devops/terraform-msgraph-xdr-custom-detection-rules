output "baseline_catalog_keys" {
  description = "Every baseline rule id in this module's catalog (the keys baseline_overrides accepts), whether or not the baseline is enabled."
  value       = sort(local.baseline_ids)
}

output "exclusions" {
  description = "Exclusions as this plan applies them: the line each tuned rule's query ends with, by rule id, and the exclusions past their date that are no longer applied."
  value = {
    applied = { for k, line in local.rule_exclusion_where : k => line if line != "" }
    expired = local.exclusions_expired
  }
}

output "ids" {
  description = "Map of rule id to the Graph detection rule id (client provided, so normally identical; kept as a map for composition symmetry with the estate)."
  value       = { for k, r in msgraph_resource.detection_rules : k => try(tostring(r.output.id), k) }
}

output "ids_zipmap" {
  description = "Map of rule id to {name, id} for easy composition, matching the estate wide zipmap convention."
  value       = { for k, r in msgraph_resource.detection_rules : k => { name = k, id = try(tostring(r.output.id), k) } }
}

output "mitre_coverage" {
  description = "ATT&CK coverage rolled up from the authored mitre blocks: tactics and techniques each map to the rule ids that cover them. Feeds the coverage report and workbooks."
  value = {
    tactics = {
      for t in distinct(flatten(values(local.rule_tactics))) :
      t => sort([for k, ts in local.rule_tactics : k if contains(ts, t)])
    }
    techniques = {
      for t in distinct(flatten(values(local.rule_techniques))) :
      t => sort([for k, ts in local.rule_techniques : k if contains(ts, t)])
    }
  }
}

output "rules" {
  description = "Metadata for every deployed rule: display name, category, source (baseline, custom_detections_dir, or custom_rules), the file it came from, status, schedule, severity, its MITRE tactics and techniques, and the analyst's own metadata block (owner, review_by and the rest), if it has one."
  value = {
    for k, r in local.rules : k => {
      category     = r.category
      display_name = try(tostring(r.raw.display_name), k)
      file         = r.file
      frequency    = try(upper(tostring(r.raw.frequency)), null)
      metadata     = try(r.raw.metadata, null)
      severity     = try(lower(tostring(r.raw.alert.severity)), null)
      source       = r.source
      status       = try(lower(tostring(r.raw.status)), "enabled")
      tactics      = local.rule_tactics[k]
      techniques   = local.rule_techniques[k]
    }
  }
}

output "rules_by_category" {
  description = "Rule ids grouped by category (the analyst facing logical separation: the first level folder for file rules, the category attribute or \"custom\" for HCL rules)."
  value = {
    for c in distinct([for k, r in local.rules : r.category]) :
    c => sort([for k, r in local.rules : k if r.category == c])
  }
}

output "rules_to_replace" {
  description = "Ids of rules that still have custom details or a MITRE mapping in Defender that their file no longer gives. Graph cannot clear either in an update: replace these rules (terraform apply -replace), or give them new ones. Empty is the healthy state."
  value = sort([
    for k, r in local.rules : k if anytrue([
      try(length(local.norm_mitre[k]) == 0 && length(msgraph_resource.detection_rules[k].output.tactics) > 0, false),
      try(length(r.raw.alert.custom_details), 0) == 0 && try(length(msgraph_resource.detection_rules[k].output.custom_details) > 0, false),
    ])
  ])
}

output "rules_using_retired_actions" {
  description = "Files of any rule still using an investigation response action whose removal from the Graph security API Microsoft announced for 2026-10-01 (initiate_investigations, collect_investigation_packages). Empty is the healthy state; surface it in a calling stack to track the migration. checks.tf warns on the same list."
  value       = local.retired_action_rules
}
