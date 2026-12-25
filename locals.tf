# -------------------------------------------------------------------------------------------------
# The rule pipeline: gather YAML files and HCL rules, validate every field against the Graph
# detectionRule schema, and normalise the analyst friendly snake_case shape into the Graph camelCase
# request body. The allowed key sets and enums below are extracted from the Graph beta $metadata
# (microsoft.graph.security namespace) and are the single source of truth for both the validator and
# the normaliser; schema/custom-detection.schema.json mirrors them for editors and CI.
#
# The module builds on the current schema only: status (not the deprecated isEnabled), tactics with
# nested techniques (not the deprecated category/mitreTechniques), entityMappings (not the
# deprecated impactedAssets) and automatedActions (not the deprecated responseActions). The
# removal of the deprecated forms from the API was announced for 2026-10-01.
# -------------------------------------------------------------------------------------------------

locals {
  # ---- allowed shapes (snake_case, the authoring schema) ----------------------------------------
  alert_keys     = ["title", "description", "severity", "recommended_actions", "mitre", "custom_details", "entity_mappings", "event_grouping_kind"]
  mitre_keys     = ["tactic", "techniques"]
  rule_top_keys  = ["id", "category", "display_name", "description", "status", "frequency", "lookback", "query", "alert", "device_groups", "log_analytics_workspace_ids", "automated_actions", "incident", "extra_body", "metadata"]
  technique_keys = ["technique", "sub_techniques"]

  isolation_types = ["full", "selective"]
  severities      = ["informational", "low", "medium", "high"]
  statuses        = ["enabled", "disabled"]

  incident_keys       = ["alert_grouping", "is_excluded_from_incident_correlation"]
  alert_grouping_keys = ["group_by_alert_fields", "group_by_custom_fields", "group_by_entities", "is_enabled", "lookback_duration", "matching_method"]

  # Graph's spelling of values that are found whatever their case and separators, as tactics are.
  event_grouping_kinds = { alertperevent = "alertPerEvent", singlealert = "singleAlert" }
  matching_methods     = { allentities = "allEntities", ruleonly = "ruleOnly", selected = "selected" }

  # What alerts can be grouped by, in the order Graph returns it: an entity by the name of its
  # entity_mappings group, an alert field by its own.
  grouping_alert_fields = [{ key = "displayname", graph = "displayName" }, { key = "severity", graph = "severity" }]
  grouping_entities = [
    { key = "urls", graph = "url" },
    { key = "accounts", graph = "user" },
    { key = "files", graph = "file" },
    { key = "hosts", graph = "machine" },
    { key = "ips", graph = "ip" },
    { key = "processes", graph = "process" },
    { key = "mailboxes", graph = "mailbox" },
    { key = "mail_clusters", graph = "mailCluster" },
    { key = "mail_messages", graph = "mailMessage" },
    { key = "security_groups", graph = "securityGroup" },
    { key = "registry_values", graph = "registryValue" },
    { key = "cloud_applications", graph = "cloudApplication" },
    { key = "oauth_applications", graph = "oAuthApplication" },
    { key = "azure_resources", graph = "azureResource" },
    { key = "amazon_resources", graph = "amazonResource" },
    { key = "google_cloud_resources", graph = "googleCloudResource" },
    { key = "teams_messages", graph = "teamsMessage" },
    { key = "dns", graph = "dns" },
    { key = "ai_agents", graph = "aiAgent" },
  ]

  # How far back Graph looks when a rule does not say, by frequency (read back from new rules).
  default_lookbacks = { PT1H = "PT4H", PT3H = "PT12H", PT12H = "P2D", P1D = "P30D" }

  # MITRE ATT&CK enterprise tactics, in the spelling the Graph API uses.
  tactics = [
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
    "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
    "Collection", "CommandAndControl", "Exfiltration", "Impact",
  ]

  sub_technique_pattern = "^T\\d{4}\\.\\d{3}$"
  technique_pattern     = "^T\\d{4}(\\.\\d{3})?$"

  # Entity mapping groups and their columns (entityMappingConfiguration and the 20 entityMapping
  # types in $metadata). Keys here are the YAML attribute names; the graph name maps translate them.
  entity_mapping_keys = {
    accounts = [
      "aad_tenant_id_column", "aad_user_id_column", "cloud_app_account_id_column",
      "display_name_column", "dns_domain_column", "full_name_column", "is_domain_joined_column",
      "name_column", "nt_domain_column", "object_guid_column", "puid_column", "sid_column",
      "upn_column", "upn_suffix_column",
    ]
    ai_agents              = ["agent_id_column", "agent_id_type_column", "agent_name_column", "hosting_platform_type_column", "instructions_column", "tenant_id_column", "vendor_column"]
    amazon_resources       = ["amazon_resource_id_column"]
    azure_resources        = ["resource_id_column"]
    cloud_applications     = ["app_id_column", "instance_name_column", "name_column", "saas_id_column"]
    dns                    = ["domain_name_column", "host_ip_address_column", "ip_address_column", "server_ip_column"]
    files                  = ["device_id_column", "device_name_column", "directory_column", "name_column", "sha1_column", "sha256_column"]
    google_cloud_resources = ["full_resource_name_column", "location_column", "location_type_column", "project_id_column", "project_number_column", "resource_name_column", "resource_type_column"]
    hosts = [
      "azure_id_column", "device_id_column", "device_ip_column", "dns_domain_column",
      "full_name_column", "is_domain_joined_column", "name_column", "net_bios_name_column",
      "nt_domain_column", "oms_agent_id_column", "os_family_column", "os_version_column",
    ]
    ips = ["address_column", "scope_column"]
    mail_clusters = [
      "cluster_group_column", "cluster_query_end_time_column", "cluster_query_start_time_column",
      "cluster_source_identifier_column", "cluster_source_type_column",
      "count_by_delivery_location_column", "count_by_delivery_status_column",
      "count_by_protection_status_column", "count_by_threat_type_column",
      "email_cluster_id_column", "is_volume_anomaly_column", "mail_count_column",
      "network_message_ids_column", "query_column", "query_time_column", "source_column",
    ]
    mail_messages = [
      "antispam_direction_column", "body_fingerprint_bin1_column", "body_fingerprint_bin2_column",
      "body_fingerprint_bin3_column", "body_fingerprint_bin4_column",
      "body_fingerprint_bin5_column", "delivery_action_column", "delivery_location_column",
      "internet_message_id_column", "language_column", "network_message_id_column",
      "p1_sender_column", "p1_sender_display_name_column", "p1_sender_domain_column",
      "p2_sender_display_name_column", "p2_sender_domain_column", "received_date_column",
      "recipient_column", "sender_column", "sender_ipv4_column", "sender_ipv6_column",
      "subject_column", "threat_detection_methods_column", "threats_column", "urls_column",
    ]
    mailboxes          = ["display_name_column", "external_directory_object_id_column", "primary_address_column", "risk_level_column", "upn_column"]
    oauth_applications = ["name_column", "oauth_app_id_column"]
    processes          = ["command_line_column", "created_date_time_column", "elevation_token_column", "id_column", "sha1_column", "sha256_column"]
    registry_keys      = ["hive_column", "key_column"]
    registry_values    = ["key_column", "value_column", "value_name_column", "value_type_column"]
    security_groups    = ["distinguished_name_column", "object_id_column", "sid_column"]
    teams_messages = [
      "delivery_action_column", "delivery_location_column", "message_id_column",
      "sender_from_address_column", "subject_column", "teams_message_source_id_column",
      "thread_id_column",
    ]
    urls = ["address_column"]
  }

  entity_mapping_graph_names = {
    accounts               = "accounts"
    ai_agents              = "aiAgents"
    amazon_resources       = "amazonResources"
    azure_resources        = "azureResources"
    cloud_applications     = "cloudApplications"
    dns                    = "dns"
    files                  = "files"
    google_cloud_resources = "googleCloudResources"
    hosts                  = "hosts"
    ips                    = "ips"
    mail_clusters          = "mailClusters"
    mail_messages          = "mailMessages"
    mailboxes              = "mailboxes"
    oauth_applications     = "oAuthApplications"
    processes              = "processes"
    registry_keys          = "registryKeys"
    registry_values        = "registryValues"
    security_groups        = "securityGroups"
    teams_messages         = "teamsMessages"
    urls                   = "urls"
  }

  # Automated response actions and their attributes (automatedActionSet in $metadata). Every action
  # here acts on real assets when the rule fires, which is why allow_automated_actions gates them.
  #
  # RETIRING: collect_investigation_packages and initiate_investigations. Microsoft announced their
  # removal from the Graph security API for 2026-10-01, following the retirement of standalone AIR on
  # 2026-09-01 (MC1411577). Graph still took both on 2026-12-24, so they are kept here and a currently
  # valid config keeps working; checks.tf warns on any rule that uses one. Migration:
  # initiate_investigations -> run_antivirus_scans (identical device_id_column shape); the
  # investigation package has no like-for-like successor, and Microsoft points at automatedAction on
  # detectionAction.
  automated_action_keys = {
    allow_files                    = ["sha1_column", "sha256_column", "device_group_names"]
    block_files                    = ["sha1_column", "sha256_column", "device_group_names"]
    collect_investigation_packages = ["device_id_column"]
    disable_users                  = ["account_sid_column"]
    force_user_password_resets     = ["account_sid_column"]
    hard_delete_emails             = ["network_message_id_column", "recipient_column"]
    initiate_investigations        = ["device_id_column"]
    isolate_devices                = ["device_id_column", "isolation_type"]
    mark_users_as_compromised      = ["account_object_id_column"]
    move_emails_to_deleted_items   = ["network_message_id_column", "recipient_column"]
    move_emails_to_inbox           = ["network_message_id_column", "recipient_column"]
    move_emails_to_junk            = ["network_message_id_column", "recipient_column"]
    restrict_app_executions        = ["device_id_column"]
    run_antivirus_scans            = ["device_id_column"]
    soft_delete_emails             = ["network_message_id_column", "recipient_column"]
    stop_and_quarantine_files      = ["device_id_column", "sha1_column"]
  }

  automated_action_graph_names = {
    allow_files                    = "allowFiles"
    block_files                    = "blockFiles"
    collect_investigation_packages = "collectInvestigationPackages"
    disable_users                  = "disableUsers"
    force_user_password_resets     = "forceUserPasswordResets"
    hard_delete_emails             = "hardDeleteEmails"
    initiate_investigations        = "initiateInvestigations"
    isolate_devices                = "isolateDevices"
    mark_users_as_compromised      = "markUsersAsCompromised"
    move_emails_to_deleted_items   = "moveEmailsToDeletedItems"
    move_emails_to_inbox           = "moveEmailsToInbox"
    move_emails_to_junk            = "moveEmailsToJunk"
    restrict_app_executions        = "restrictAppExecutions"
    run_antivirus_scans            = "runAntivirusScans"
    soft_delete_emails             = "softDeleteEmails"
    stop_and_quarantine_files      = "stopAndQuarantineFiles"
  }

  # Rules using an action Microsoft is removing (see the RETIRING note above). Derived once so
  # checks.tf and the rules_using_retired_actions output cannot drift apart, and so the module's own
  # tests can assert the detection actually fires: an untested warning is one that never fires.
  retired_actions = ["collect_investigation_packages", "initiate_investigations"]
  retired_action_rules = sort([
    for k, r in local.rules : r.file
    if anytrue([for a in local.retired_actions : length(try(r.raw.automated_actions[a], [])) > 0])
  ])

  # Every other action, empty: what a rule without any is sent, since Graph keeps the actions an
  # update leaves out. The lists also make an action added in the portal show in the next plan.
  no_automated_actions = {
    for a, graph in local.automated_action_graph_names : graph => [] if !contains(local.retired_actions, a)
  }

  override_keys = ["enabled", "status", "frequency", "lookback", "severity", "device_groups"]

  # Attribute names whose generic snake_case to camelCase conversion would be wrong.
  camel_overrides = { oauth_app_id_column = "oAuthAppIdColumn" }

  # Value normalisation, best endeavours for analyst input: KEYS are strict (they are the schema
  # contract and editors autocomplete them), VALUES are forgiving. status, severity and isolation
  # types compare and emit lowercased; frequencies and technique ids uppercased (pt1h, t1110);
  # tactics resolve case and separator insensitively through this map (credential access,
  # credential-access and CredentialAccess all canonicalise, and the British DefenceEvasion maps to
  # the API's DefenseEvasion). Unknown values still fail the plan with the canonical list named.
  tactic_canonical = {
    collection          = "Collection"
    commandandcontrol   = "CommandAndControl"
    credentialaccess    = "CredentialAccess"
    defenceevasion      = "DefenseEvasion"
    defenseevasion      = "DefenseEvasion"
    discovery           = "Discovery"
    execution           = "Execution"
    exfiltration        = "Exfiltration"
    impact              = "Impact"
    initialaccess       = "InitialAccess"
    lateralmovement     = "LateralMovement"
    persistence         = "Persistence"
    privilegeescalation = "PrivilegeEscalation"
    reconnaissance      = "Reconnaissance"
    resourcedevelopment = "ResourceDevelopment"
  }
}

# -------------------------------------------------------------------------------------------------
# Gather: baseline catalog files, analyst directory files, and HCL rules, each carried with its
# provenance (file) so every validation message names the offending source.
# -------------------------------------------------------------------------------------------------
locals {
  baseline_files = fileset("${path.module}/catalog", "**/*.{yaml,yml}")
  custom_files   = var.custom_detections_dir != null ? fileset(var.custom_detections_dir, "**/*.{yaml,yml}") : toset([])

  baseline_entries_all = [
    for f in sort(local.baseline_files) : {
      source   = "baseline"
      file     = "catalog/${f}"
      category = length(split("/", f)) > 1 ? split("/", f)[0] : "uncategorised"
      slug     = replace(basename(f), "/\\.(yaml|yml)$/", "")
      raw      = try(yamldecode(file("${path.module}/catalog/${f}")), "__YAML_PARSE_ERROR__")
    }
  ]

  custom_file_entries_all = [
    for f in sort(local.custom_files) : {
      source   = "custom_detections_dir"
      file     = "${var.custom_detections_dir}/${f}"
      category = length(split("/", f)) > 1 ? split("/", f)[0] : "uncategorised"
      slug     = replace(basename(f), "/\\.(yaml|yml)$/", "")
      raw      = try(yamldecode(file("${var.custom_detections_dir}/${f}")), "__YAML_PARSE_ERROR__")
    }
  ]

  # The un-prefixed id: an explicit id field wins, else the file name. baseline_overrides key on it.
  baseline_keyed_all = [
    for e in local.baseline_entries_all : merge(e, {
      base_key = can(keys(e.raw)) ? coalesce(try(tostring(e.raw.id), null), e.slug) : e.slug
    })
  ]

  baseline_ids = [for e in local.baseline_keyed_all : e.base_key]

  # Apply overrides (tunable fields merged over the catalog values) and drop enabled = false rules;
  # baseline_enabled = false drops the whole set.
  baseline_keyed = [
    for e in local.baseline_keyed_all : merge(e, {
      # try() instead of a ternary: the merged object gains attributes the unmerged one lacks, which
      # a conditional cannot type-unify; merge() on the parse error sentinel throws and falls back.
      # All but severity override at the top level; severity lives under alert.
      raw = try(
        merge(
          e.raw,
          { for ok, ov in try(var.baseline_overrides[e.base_key], {}) : ok => ov if contains(["status", "frequency", "lookback", "device_groups"], ok) },
          { for ok, ov in try(var.baseline_overrides[e.base_key], {}) : "alert" => merge(e.raw.alert, { severity = ov }) if ok == "severity" },
        ),
        e.raw,
      )
    }) if var.baseline_enabled && try(var.baseline_overrides[e.base_key].enabled, true) != false
  ]

  custom_file_keyed = [
    for e in local.custom_file_entries_all : merge(e, {
      base_key = can(keys(e.raw)) ? coalesce(try(tostring(e.raw.id), null), e.slug) : e.slug
    })
  ]

  hcl_entries = [
    for k in sort(keys(var.custom_rules)) : {
      source   = "custom_rules"
      file     = format("custom_rules[%q]", k)
      category = "custom"
      slug     = k
      base_key = k
      raw      = var.custom_rules[k]
    }
  ]

  # Every rule from every source, with its final (prefixed) id and effective category.
  keyed_entries = [
    for e in concat(local.baseline_keyed, local.custom_file_keyed, local.hcl_entries) : merge(e, {
      key      = "${var.id_prefix != null ? var.id_prefix : ""}${e.base_key}"
      category = can(keys(e.raw)) ? coalesce(try(tostring(e.raw.category), null), e.category) : e.category
      valid    = can(keys(e.raw))
    })
  ]

  # Group by id so duplicates are reported instead of crashing a map comprehension; the deduped map
  # drives the detailed validation and the resource for_each.
  grouped_entries = { for e in local.keyed_entries : e.key => e... }
  rules           = { for k, v in local.grouped_entries : k => v[0] }
}

# -------------------------------------------------------------------------------------------------
# Validate: every family of checks appends messages that name the offending file and field. Any
# message fails the plan through the schema guard in main.tf. Detailed families run over the
# deduped map; parse, duplicate and top level families run over every entry.
# -------------------------------------------------------------------------------------------------
locals {
  # The minutes in each duration a rule gives, and Graph's own spelling of it: PT24H reads back as
  # P1D and PT90M as PT1H30M, so a rule sent as written would show a change on every plan.
  duration_pattern = "^P(?:(\\d+)D)?(?:T(?:(\\d+)H)?(?:(\\d+)M)?(?:0+S)?)?$"
  duration_minutes = {
    for d in distinct(flatten([
      for k, r in local.rules : [
        try(upper(tostring(r.raw.frequency)), ""), try(upper(tostring(r.raw.lookback)), ""),
        try(upper(tostring(r.raw.incident.alert_grouping.lookback_duration)), ""),
      ]
    ])) :
    d => sum([for i, n in regex(local.duration_pattern, d) : try(tonumber(n) * [1440, 60, 1][i], 0)])
    if can(regex(local.duration_pattern, d))
  }
  duration_text = {
    for d, m in local.duration_minutes : d => m == 0 ? "PT0S" : join("", [
      "P", m >= 1440 ? "${floor(m / 1440)}D" : "", m % 1440 > 0 ? "T" : "",
      m % 1440 >= 60 ? "${floor(m % 1440 / 60)}H" : "", m % 60 > 0 ? "${m % 60}M" : "",
    ])
  }

  v_parse = [for e in local.keyed_entries : "${e.file}: not readable as a YAML mapping (parse error, or the document is not a mapping)" if !e.valid]

  v_duplicates = [
    for k, v in local.grouped_entries :
    "rule id ${k}: defined ${length(v)} times (${join(", ", [for e in v : e.file])}); rule ids must be unique across the baseline, the directory and custom_rules"
    if length(v) > 1
  ]

  v_top_keys = flatten([
    for e in local.keyed_entries : [
      for uk in(e.valid ? setsubtract(keys(e.raw), local.rule_top_keys) : []) :
      "${e.file}: unknown attribute ${uk} (allowed: ${join(", ", local.rule_top_keys)})"
    ]
  ])

  v_required = flatten([
    for e in local.keyed_entries : [
      for rk in ["display_name", "query", "frequency", "alert"] :
      "${e.file}: required attribute ${rk} is missing"
      if e.valid && !try(contains(keys(e.raw), rk), true)
    ]
  ])

  v_hcl_id = [
    for e in local.keyed_entries :
    "${e.file}: do not set id on custom_rules entries (the map key is the rule id)"
    if e.valid && e.source == "custom_rules" && try(contains(keys(e.raw), "id"), false)
  ]

  v_key_format = [
    for e in local.keyed_entries :
    "${e.file}: rule id ${e.key} is invalid (start with a letter or digit; letters, digits, dots, underscores and hyphens only; 128 characters maximum)"
    if !can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", e.key))
  ]

  v_display_name = [
    for k, r in local.rules :
    "${r.file}: display_name must be a non empty string"
    if r.valid && try(contains(keys(r.raw), "display_name"), false) && trimspace(try(tostring(r.raw.display_name), "")) == ""
  ]

  v_status = [
    for k, r in local.rules :
    "${r.file}: status ${try(tostring(r.raw.status), "(not a string)")} is invalid (allowed: ${join(", ", local.statuses)})"
    if r.valid && try(contains(keys(r.raw), "status"), false) && !contains(local.statuses, try(lower(tostring(r.raw.status)), ""))
  ]

  v_frequency = [
    for k, r in local.rules :
    "${r.file}: frequency ${try(tostring(r.raw.frequency), "(not a string)")} is not in allowed_frequencies (${join(", ", var.allowed_frequencies)})"
    if r.valid && try(contains(keys(r.raw), "frequency"), false) && !contains([for f in var.allowed_frequencies : upper(f)], try(upper(tostring(r.raw.frequency)), ""))
  ]

  # Graph answers 200 to an update whose lookback is shorter than the frequency or over 30 days, and
  # keeps the old rule, so both have to fail here.
  v_lookback = flatten([
    for k, r in local.rules : [
      for lb in [try(upper(tostring(r.raw.lookback)), "(not a string)")] : (
        local.rule_frequency[k] == "PT0S" ? ["${r.file}: lookback does not apply to a Continuous rule (frequency PT0S)"] :
        !contains(keys(local.duration_minutes), lb) ? ["${r.file}: lookback ${lb} must be a duration in days, hours and minutes, such as P7D, PT12H or PT90M"] :
        local.duration_minutes[lb] > 43200 ? ["${r.file}: lookback ${lb} is over 30 days, the most Graph takes"] :
        local.duration_minutes[lb] < lookup(local.duration_minutes, try(upper(tostring(r.raw.frequency)), ""), 0) ? ["${r.file}: lookback ${lb} is shorter than the rule's frequency, which would leave events between two runs unread"] : []
      )
    ] if r.valid && try(contains(keys(r.raw), "lookback"), false)
  ])

  # metadata is the analyst's record of a rule (its owner, when to review it, what it needs, its
  # known false positives and references). It is never sent to Graph; only its shape is checked.
  v_metadata = flatten([
    for k, r in local.rules : (
      r.valid && try(contains(keys(r.raw), "metadata"), false) ? (
        can(keys(r.raw.metadata)) ? concat(
          try(contains(keys(r.raw.metadata), "review_by"), false) && !can(formatdate("YYYY", "${substr(try(tostring(r.raw.metadata.review_by), ""), 0, min(10, length(try(tostring(r.raw.metadata.review_by), ""))))}T00:00:00Z")) ? ["${r.file}: metadata.review_by must be a date such as 2027-03-31"] : [],
          [
            for lk in ["licences", "false_positives", "references"] :
            "${r.file}: metadata.${lk} must be a list of strings"
            if try(contains(keys(r.raw.metadata), lk), false) && !can([for item in r.raw.metadata[lk] : tostring(item)])
          ],
        ) : ["${r.file}: metadata must be a mapping"]
      ) : []
    )
  ])

  v_query = [
    for k, r in local.rules :
    "${r.file}: query must be a non empty string of KQL"
    if r.valid && try(contains(keys(r.raw), "query"), false) && trimspace(try(tostring(r.raw.query), "")) == ""
  ]

  v_device_groups = flatten([
    for k, r in local.rules : (
      r.valid && try(contains(keys(r.raw), "device_groups"), false) ? (
        can(concat(r.raw.device_groups, [])) ? [
          for dg in r.raw.device_groups :
          "${r.file}: device_groups entries must be non empty strings"
          if trimspace(try(tostring(dg), "")) == ""
        ] : ["${r.file}: device_groups must be a list of device group names"]
      ) : []
    )
  ])

  v_workspaces = flatten([
    for k, r in local.rules : (
      can(concat(r.raw.log_analytics_workspace_ids, [])) ? concat(
        length(r.raw.log_analytics_workspace_ids) > 1 ? ["${r.file}: log_analytics_workspace_ids takes one workspace, the most Graph accepts"] : [],
        [
          for w in r.raw.log_analytics_workspace_ids :
          "${r.file}: log_analytics_workspace_ids entries must be workspace ids, each a GUID"
          if !can(regex("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$", tostring(w)))
        ],
      ) : ["${r.file}: log_analytics_workspace_ids must be a list"]
    ) if r.valid && try(contains(keys(r.raw), "log_analytics_workspace_ids"), false)
  ])

  # ---- incident block ----
  v_incident = flatten([
    for k, r in local.rules : (
      can(keys(r.raw.incident)) ? concat(
        [
          for uk in setsubtract(keys(r.raw.incident), local.incident_keys) :
          "${r.file}: unknown incident attribute ${uk} (allowed: ${join(", ", local.incident_keys)})"
        ],
        can(tobool(try(r.raw.incident.is_excluded_from_incident_correlation, false))) ? [] : ["${r.file}: incident.is_excluded_from_incident_correlation must be true or false"],
        contains(keys(r.raw.incident), "alert_grouping") && !contains(keys(local.alert_grouping), k) ? ["${r.file}: incident.alert_grouping must be a mapping"] : [],
      ) : ["${r.file}: incident must be a mapping"]
    ) if r.valid && try(contains(keys(r.raw), "incident"), false)
  ])

  # The alert_grouping block of each rule that has one, its choices as text.
  alert_grouping = {
    for k, r in local.rules : k => {
      raw           = r.raw.incident.alert_grouping
      method        = replace(lower(try(tostring(r.raw.incident.alert_grouping.matching_method), "allEntities")), "/[ _-]/", "")
      lookback      = try(upper(tostring(r.raw.incident.alert_grouping.lookback_duration)), "PT5H")
      entities      = try([for e in r.raw.incident.alert_grouping.group_by_entities : lower(tostring(e))], [])
      alert_fields  = try([for f in r.raw.incident.alert_grouping.group_by_alert_fields : replace(lower(tostring(f)), "/[ _-]/", "")], [])
      custom_fields = try([for c in r.raw.incident.alert_grouping.group_by_custom_fields : tostring(c)], [])
    } if can(keys(r.raw.incident.alert_grouping))
  }

  # Graph also answers 200, and keeps the old rule, when an update groups by an entity or a detail
  # the rule does not map.
  v_alert_grouping = flatten([
    for k, g in local.alert_grouping : [
      for f in [local.rules[k].file] : concat(
        [
          for uk in setsubtract(keys(g.raw), local.alert_grouping_keys) :
          "${f}: unknown alert_grouping attribute ${uk} (allowed: ${join(", ", local.alert_grouping_keys)})"
        ],
        can(tobool(try(g.raw.is_enabled, true))) ? [] : ["${f}: alert_grouping is_enabled must be true or false"],
        g.lookback == "PT5H" || try(local.duration_minutes[g.lookback] >= 5 && local.duration_minutes[g.lookback] <= 10080, false) ? [] :
        ["${f}: alert_grouping lookback_duration ${g.lookback} must be a duration from PT5M to P7D"],
        contains(keys(local.matching_methods), g.method) ? [] : ["${f}: alert_grouping matching_method is invalid (allowed: ${join(", ", values(local.matching_methods))})"],
        [
          for a in ["group_by_alert_fields", "group_by_custom_fields", "group_by_entities"] :
          "${f}: alert_grouping ${a} must be a list"
          if contains(keys(g.raw), a) && !can(concat(g.raw[a], []))
        ],
        [
          for a in setsubtract(g.alert_fields, local.grouping_alert_fields[*].key) :
          "${f}: alert_grouping group_by_alert_fields ${a} is invalid (allowed: ${join(", ", local.grouping_alert_fields[*].graph)})"
        ],
        [
          for e in setsubtract(g.entities, setintersection(local.grouping_entities[*].key, try(keys(local.rules[k].raw.alert.entity_mappings), []))) :
          "${f}: alert_grouping group_by_entities ${e} must be one of the rule's own entity_mappings that alerts can be grouped by"
        ],
        [
          for c in setsubtract(g.custom_fields, try(keys(local.rules[k].raw.alert.custom_details), [])) :
          "${f}: alert_grouping group_by_custom_fields ${c} must be one of the rule's own custom_details"
        ],
        (g.method == "selected") == (length(concat(g.entities, g.alert_fields, g.custom_fields)) > 0) ? [] :
        ["${f}: alert_grouping matching_method selected and the group_by lists go together: give both, or neither"],
      )
    ]
  ])

  # ---- alert block ----
  v_alert = flatten([
    for k, r in local.rules : (
      r.valid && try(contains(keys(r.raw), "alert"), false) ? (
        can(keys(r.raw.alert)) ? concat(
          [
            for uk in setsubtract(keys(r.raw.alert), local.alert_keys) :
            "${r.file}: unknown alert attribute ${uk} (allowed: ${join(", ", local.alert_keys)})"
          ],
          contains(keys(r.raw.alert), "severity") ? (
            contains(local.severities, try(lower(tostring(r.raw.alert.severity)), "")) ? [] :
            ["${r.file}: alert.severity ${try(tostring(r.raw.alert.severity), "(not a string)")} is invalid (allowed: ${join(", ", local.severities)})"]
          ) : ["${r.file}: required attribute alert.severity is missing"],
          contains(keys(r.raw.alert), "custom_details") ? (
            can(keys(r.raw.alert.custom_details)) ? [
              for dk, dv in r.raw.alert.custom_details :
              "${r.file}: alert.custom_details ${dk} must name a non empty query column"
              if trimspace(try(tostring(dv), "")) == ""
            ] : ["${r.file}: alert.custom_details must be a mapping of detail name to query column"]
          ) : [],
          [
            for eg in [lookup(local.event_grouping_kinds, replace(lower(try(tostring(r.raw.alert.event_grouping_kind), "?")), "/[ _-]/", ""), null)] :
            eg == null ? "${r.file}: alert.event_grouping_kind is invalid (allowed: ${join(", ", values(local.event_grouping_kinds))})" :
            "${r.file}: alert.event_grouping_kind singleAlert needs a schedule: a Continuous rule (frequency PT0S) raises an alert for each event"
            if contains(keys(r.raw.alert), "event_grouping_kind") && (eg == null || (try(eg == "singleAlert", false) && local.rule_frequency[k] == "PT0S"))
          ],
        ) : ["${r.file}: alert must be a mapping"]
      ) : []
    )
  ])

  # ---- MITRE mapping ----
  v_mitre = flatten([
    for k, r in local.rules : (
      try(contains(keys(r.raw.alert), "mitre"), false) ? (
        can(concat(r.raw.alert.mitre, [])) ? [
          for m in r.raw.alert.mitre : (
            can(keys(m)) ? concat(
              [
                for uk in setsubtract(keys(m), local.mitre_keys) :
                "${r.file}: unknown mitre attribute ${uk} (allowed: ${join(", ", local.mitre_keys)})"
              ],
              contains(keys(m), "tactic") ? (
                contains(keys(local.tactic_canonical), replace(lower(try(tostring(m.tactic), "?")), "/[ _-]/", "")) ? [] :
                ["${r.file}: mitre tactic ${try(tostring(m.tactic), "(not a string)")} is not a MITRE ATT&CK enterprise tactic (allowed: ${join(", ", local.tactics)})"]
              ) : ["${r.file}: every mitre entry needs a tactic"],
              contains(keys(m), "techniques") ? (
                can(concat(m.techniques, [])) ? flatten([
                  for t in m.techniques : (
                    can(tostring(t)) ? (
                      can(regex(local.technique_pattern, upper(tostring(t)))) ? [] :
                      ["${r.file}: technique ${tostring(t)} must look like T1059 or T1059.001"]
                      ) : (
                      can(keys(t)) ? concat(
                        [
                          for uk in setsubtract(keys(t), local.technique_keys) :
                          "${r.file}: unknown technique attribute ${uk} (allowed: ${join(", ", local.technique_keys)})"
                        ],
                        can(regex(local.technique_pattern, try(upper(tostring(t.technique)), ""))) ? [] :
                        ["${r.file}: technique ${try(tostring(t.technique), "(missing)")} must look like T1059 or T1059.001"],
                        contains(keys(t), "sub_techniques") ? (
                          can(concat(t.sub_techniques, [])) ? [
                            for st in t.sub_techniques :
                            "${r.file}: sub technique ${try(tostring(st), "(not a string)")} must look like T1059.001"
                            if !can(regex(local.sub_technique_pattern, try(upper(tostring(st)), "")))
                          ] : ["${r.file}: sub_techniques must be a list"]
                        ) : [],
                      ) : ["${r.file}: techniques entries must be strings or mappings"]
                    )
                  )
                ]) : ["${r.file}: techniques must be a list"]
              ) : [],
            ) : ["${r.file}: mitre entries must be mappings"]
          )
        ] : [["${r.file}: alert.mitre must be a list of tactic mappings"]]
      ) : []
    )
  ])

  # ---- entity mappings ----
  v_entity_mappings = flatten([
    for k, r in local.rules : (
      try(contains(keys(r.raw.alert), "entity_mappings"), false) ? (
        can(keys(r.raw.alert.entity_mappings)) ? concat(
          [
            for uk in setsubtract(keys(r.raw.alert.entity_mappings), keys(local.entity_mapping_keys)) :
            "${r.file}: unknown entity mapping group ${uk} (allowed: ${join(", ", sort(keys(local.entity_mapping_keys)))})"
          ],
          flatten([
            for g, items in r.raw.alert.entity_mappings : (
              contains(keys(local.entity_mapping_keys), g) ? (
                can(concat(items, [])) ? flatten([
                  for it in items : (
                    can(keys(it)) ? concat(
                      [
                        for uk in setsubtract(keys(it), local.entity_mapping_keys[g]) :
                        "${r.file}: unknown ${g} mapping attribute ${uk} (allowed: ${join(", ", local.entity_mapping_keys[g])})"
                      ],
                      [
                        for ck, cv in it :
                        "${r.file}: ${g} mapping attribute ${ck} must name a non empty query column"
                        if trimspace(try(tostring(cv), "")) == ""
                      ],
                    ) : ["${r.file}: ${g} mappings must be a list of mappings"]
                  )
                ]) : ["${r.file}: entity mapping group ${g} must be a list"]
              ) : []
            )
          ]),
        ) : ["${r.file}: alert.entity_mappings must be a mapping of entity groups"]
      ) : []
    )
  ])

  # Live 400 (InvalidInput): "Entity mapping for 'MailMessage' is invalid. At least one mandatory
  # field combination must have non-empty column values." The proven good shape maps network
  # message id, recipient and sender together (the four column baseline rule created clean; a
  # network id plus recipient pair was rejected).
  v_mail_message_combo = flatten([
    for k, r in local.rules : [
      for it in try(concat(r.raw.alert.entity_mappings.mail_messages, []), []) :
      "${r.file}: mail_messages mappings must set network_message_id_column, recipient_column and sender_column together (the API rejects lesser combinations; subject_column is recommended too)"
      if can(keys(it)) && length(setsubtract(["network_message_id_column", "recipient_column", "sender_column"], keys(it))) > 0
    ]
  ])

  # Live 400 (BadRequest): "At least one asset entity (Machine, User, or Mailbox) or an IP entity
  # must be included." Every rule must map at least one asset from the query results.
  v_asset_entity = [
    for k, r in local.rules :
    "${r.file}: at least one asset entity mapping is required (accounts, hosts, mailboxes, or ips); related evidence entities like mail_messages or files are not enough for the API"
    if r.valid && length(setintersection(["accounts", "hosts", "mailboxes", "ips"], keys(can(keys(try(r.raw.alert.entity_mappings, 0))) ? r.raw.alert.entity_mappings : {}))) == 0
  ]

  # Product documented caps: 20 custom detail pairs per rule, and up to three {{Column}} dynamic
  # references in each of the alert title and description.
  v_custom_details_cap = [
    for k, r in local.rules :
    "${r.file}: alert.custom_details carries ${length(try(r.raw.alert.custom_details, {}))} pairs; the service caps a rule at 20"
    if r.valid && (can(keys(try(r.raw.alert.custom_details, 0))) ? try(length(r.raw.alert.custom_details), 0) > 20 : false)
  ]

  v_dynamic_refs = concat(
    [
      for k, r in local.rules :
      "${r.file}: alert.title references more than three columns with {{ }}; the service supports up to three per field"
      if r.valid && length(regexall("\\{\\{", try(tostring(r.raw.alert.title), ""))) > 3
    ],
    [
      for k, r in local.rules :
      "${r.file}: alert.description references more than three columns with {{ }}; the service supports up to three per field"
      if r.valid && length(regexall("\\{\\{", try(tostring(r.raw.alert.description), ""))) > 3
    ],
  )

  # Continuous (NRT) rules run under documented restrictions: one table, no joins, unions or
  # externaldata, and no comment lines, against a supported table allow-list.
  nrt_supported_tables = [
    "AlertEvidence", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo",
    "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceLogonEvents", "DeviceNetworkEvents",
    "DeviceNetworkInfo", "DeviceInfo", "DeviceProcessEvents", "DeviceRegistryEvents",
    "EmailAttachmentInfo", "EmailEvents", "EmailPostDeliveryEvents", "EmailUrlInfo",
    "IdentityDirectoryEvents", "IdentityLogonEvents", "IdentityQueryEvents", "UrlClickEvents",
    "AuditLogs", "AWSCloudTrail", "AWSGuardDuty", "AzureActivity", "CommonSecurityLog",
    "GCPAuditLogs", "MicrosoftGraphActivityLogs", "OfficeActivity", "ProofpointPOD",
    "SecurityAlert", "SecurityEvent", "SigninLogs",
  ]

  # A query with each string it writes emptied, so that the words and the comment marker below
  # are looked for in the query's own text and not in what it compares with: has "-join" is no
  # join, and startswith "https://" no comment. Fenced strings first (``` or ~~~, which may run
  # over lines), then verbatim ones (@"...", a quote doubled), then the others (a quote escaped).
  kql_string = join("|", [
    "```[\\s\\S]*?```", "~~~[\\s\\S]*?~~~",
    "@\"(?:[^\"\\n]|\"\")*\"", "@'(?:[^'\\n]|'')*'",
    "\"(?:[^\"\\\\\\n]|\\\\.)*\"", "'(?:[^'\\\\\\n]|\\\\.)*'",
  ])
  nrt_query_text = {
    for k, r in local.rules : k => replace(try(tostring(r.raw.query), ""), "/${local.kql_string}/", "\"\"")
    if r.valid && try(upper(tostring(r.raw.frequency)), "") == "PT0S"
  }

  v_nrt = flatten([
    for k, r in local.rules : (
      r.valid && try(upper(tostring(r.raw.frequency)), "") == "PT0S" ? concat(
        length(regexall("(?i)\\bjoin\\b|\\bunion\\b|externaldata", local.nrt_query_text[k])) > 0 ?
        ["${r.file}: Continuous (NRT) queries must not use join, union, or externaldata"] : [],
        length(regexall("//", local.nrt_query_text[k])) > 0 ?
        ["${r.file}: Continuous (NRT) queries must not contain comment lines"] : [],
        contains(local.nrt_supported_tables, try(trimspace(split("|", tostring(r.raw.query))[0]), "")) ? [] :
        ["${r.file}: Continuous (NRT) supports a fixed table list, and '${try(trimspace(split("|", tostring(r.raw.query))[0]), "?")}' is not on it (see the docs; use an hourly schedule instead)"],
      ) : []
    )
  ])

  # ---- automated actions (destructive, gated) ----
  v_actions_gate = var.allow_automated_actions ? [] : [
    for k, r in local.rules :
    "${r.file}: declares automated_actions but allow_automated_actions is false on this module call; automated response actions act on real assets and are a deliberate opt in"
    if r.valid && try(contains(keys(r.raw), "automated_actions"), false)
  ]

  v_automated_actions = flatten([
    for k, r in local.rules : (
      r.valid && try(contains(keys(r.raw), "automated_actions"), false) ? (
        can(keys(r.raw.automated_actions)) ? concat(
          [
            for uk in setsubtract(keys(r.raw.automated_actions), keys(local.automated_action_keys)) :
            "${r.file}: unknown automated action ${uk} (allowed: ${join(", ", sort(keys(local.automated_action_keys)))})"
          ],
          flatten([
            for g, items in r.raw.automated_actions : (
              contains(keys(local.automated_action_keys), g) ? (
                can(concat(items, [])) ? flatten([
                  for it in items : (
                    can(keys(it)) ? concat(
                      [
                        for uk in setsubtract(keys(it), local.automated_action_keys[g]) :
                        "${r.file}: unknown ${g} attribute ${uk} (allowed: ${join(", ", local.automated_action_keys[g])})"
                      ],
                      [
                        for ck, cv in it :
                        "${r.file}: ${g} attribute ${ck} must name a non empty query column"
                        if ck != "device_group_names" && ck != "isolation_type" && trimspace(try(tostring(cv), "")) == ""
                      ],
                      contains(keys(it), "isolation_type") && !contains(local.isolation_types, try(lower(tostring(it.isolation_type)), "")) ?
                      ["${r.file}: ${g} isolation_type ${try(tostring(it.isolation_type), "(not a string)")} is invalid (allowed: ${join(", ", local.isolation_types)})"] : [],
                      contains(keys(it), "device_group_names") && !can(concat(it.device_group_names, [])) ?
                      ["${r.file}: ${g} device_group_names must be a list of device group names"] : [],
                    ) : ["${r.file}: ${g} entries must be mappings"]
                  )
                ]) : ["${r.file}: automated action ${g} must be a list"]
              ) : []
            )
          ]),
        ) : ["${r.file}: automated_actions must be a mapping of action groups"]
      ) : []
    )
  ])

  # ---- baseline overrides ----
  v_overrides = flatten([
    for ok, ov in var.baseline_overrides : concat(
      contains(local.baseline_ids, ok) ? [] : ["baseline_overrides[${ok}]: no baseline rule has this id (the baseline_catalog_keys output lists them)"],
      var.baseline_enabled ? [] : ["baseline_overrides[${ok}]: baseline_enabled is false, so overrides have no effect; remove them or re-enable the baseline"],
      can(keys(ov)) ? concat(
        [
          for uk in setsubtract(keys(ov), local.override_keys) :
          "baseline_overrides[${ok}]: unknown attribute ${uk} (allowed: ${join(", ", local.override_keys)})"
        ],
        contains(keys(ov), "status") && !contains(local.statuses, try(lower(tostring(ov.status)), "")) ?
        ["baseline_overrides[${ok}]: status must be one of ${join(", ", local.statuses)}"] : [],
        contains(keys(ov), "frequency") && !contains([for f in var.allowed_frequencies : upper(f)], try(upper(tostring(ov.frequency)), "")) ?
        ["baseline_overrides[${ok}]: frequency must be in allowed_frequencies (${join(", ", var.allowed_frequencies)})"] : [],
        contains(keys(ov), "severity") && !contains(local.severities, try(lower(tostring(ov.severity)), "")) ?
        ["baseline_overrides[${ok}]: severity must be one of ${join(", ", local.severities)}"] : [],
      ) : ["baseline_overrides[${ok}]: must be a mapping"],
    )
  ])

  schema_violations = sort(concat(
    local.v_parse, local.v_duplicates, local.v_top_keys, local.v_required, local.v_hcl_id,
    local.v_key_format, local.v_display_name, local.v_status, local.v_frequency, local.v_lookback,
    local.v_query, local.v_device_groups, local.v_workspaces, local.v_incident,
    local.v_alert_grouping, local.v_alert, local.v_mitre, local.v_entity_mappings,
    local.v_mail_message_combo, local.v_asset_entity, local.v_custom_details_cap,
    local.v_dynamic_refs, local.v_nrt, local.v_actions_gate, local.v_automated_actions,
    local.v_overrides, local.v_metadata, local.v_exclusions,
  ))
}

# -------------------------------------------------------------------------------------------------
# Normalise: snake_case authoring shape to the Graph camelCase body. Every access is guarded with
# try() so a rule that failed validation never crashes evaluation; the schema guard fails the plan
# with the real message instead. Column attributes convert generically (sha1_column to sha1Column),
# with camel_overrides for the names the generic rule would get wrong.
# -------------------------------------------------------------------------------------------------
locals {
  # Techniques normalise in two filtered passes (bare strings, then mappings) because a single
  # ternary cannot unify the two shapes into one type.
  norm_mitre = {
    for k, r in local.rules : k => [
      for m in try(concat(r.raw.alert.mitre, []), []) : merge(
        { tactic = lookup(local.tactic_canonical, replace(lower(try(tostring(m.tactic), "unknown")), "/[ _-]/", ""), try(tostring(m.tactic), "unknown")) },
        {
          techniques = concat(
            [
              for t in try(concat(m.techniques, []), []) :
              { technique = upper(tostring(t)) } if can(tostring(t))
            ],
            [
              for t in try(concat(m.techniques, []), []) :
              merge(
                { technique = try(upper(tostring(t.technique)), "unknown") },
                try(length(t.sub_techniques) > 0, false) ? { subTechniques = [for st in try(concat(t.sub_techniques, []), []) : try(upper(tostring(st)), "unknown")] } : {},
              ) if !can(tostring(t))
            ],
          )
        },
      )
    ] if r.valid
  }

  norm_entity_mappings = {
    for k, r in local.rules : k => {
      for g, items in(can(keys(try(r.raw.alert.entity_mappings, 0))) ? r.raw.alert.entity_mappings : {}) :
      lookup(local.entity_mapping_graph_names, g, g) => [
        for it in try(concat(items, []), []) : {
          for ck, cv in(can(keys(it)) ? it : {}) :
          lookup(local.camel_overrides, ck, join("", [for i, p in split("_", ck) : i == 0 ? p : title(p)])) => cv
        }
      ]
    } if r.valid
  }

  # isolation_type merges separately (lowercased) because a ternary over the mixed value types the
  # generic pass carries (strings and the device_group_names list) cannot type-unify.
  norm_automated_actions = {
    for k, r in local.rules : k => {
      for g, items in(can(keys(try(r.raw.automated_actions, 0))) ? r.raw.automated_actions : {}) :
      lookup(local.automated_action_graph_names, g, g) => [
        for it in try(concat(items, []), []) : merge(
          {
            for ck, cv in(can(keys(it)) ? it : {}) :
            lookup(local.camel_overrides, ck, join("", [for i, p in split("_", ck) : i == 0 ? p : title(p)])) => cv
            if ck != "isolation_type"
          },
          {
            for ck, cv in(can(keys(it)) ? it : {}) :
            "isolationType" => try(lower(tostring(cv)), "unknown")
            if ck == "isolation_type"
          },
        )
      ]
    } if r.valid
  }

  rule_frequency = {
    for k, r in local.rules : k => lookup(local.duration_text, try(upper(tostring(r.raw.frequency)), "PT24H"), try(upper(tostring(r.raw.frequency)), "P1D"))
  }

  # A frequency of the caller's own has no default here, so its lookback is sent only when given.
  rule_lookback = {
    for k, r in local.rules : k => lookup(local.duration_text, try(upper(tostring(r.raw.lookback)), ""), lookup(local.default_lookbacks, local.rule_frequency[k], null))
  }

  norm_incident = {
    for k, r in local.rules : k => {
      isExcludedFromIncidentCorrelation = try(coalesce(tobool(r.raw.incident.is_excluded_from_incident_correlation)), false)
      alertGroupingConfiguration = {
        isEnabled           = contains(keys(local.alert_grouping), k) ? try(coalesce(tobool(local.alert_grouping[k].raw.is_enabled)), true) : false
        lookbackDuration    = try(local.duration_text[local.alert_grouping[k].lookback], "PT5H")
        matchingMethod      = try(local.matching_methods[local.alert_grouping[k].method], "allEntities")
        groupByEntities     = try(coalesce(join(",", [for e in local.grouping_entities : e.graph if contains(local.alert_grouping[k].entities, e.key)])), "none")
        groupByAlertFields  = try(coalesce(join(",", [for f in local.grouping_alert_fields : f.graph if contains(local.alert_grouping[k].alert_fields, f.key)])), "none")
        groupByCustomFields = try(local.alert_grouping[k].custom_fields, [])
      }
    }
  }

  # The provider sends nothing when all an update does is take a name out of a block (a detail, an
  # entity group), and reports success. So the names go along as an annotation, which Graph ignores:
  # when one goes, that has changed and the whole of detectionAction is sent.
  setting_names = {
    for k, r in local.rules : k => join(", ", sort(concat(
      try(keys(r.raw.alert.custom_details), []), keys(local.norm_entity_mappings[k]), keys(local.norm_automated_actions[k]),
    ))) if r.valid
  }

  # Graph keeps whatever an update leaves out, so a setting taken out of a rule would live on in
  # Defender: an action would go on running. Every setting is therefore always sent, one the rule
  # does not give as its default. Graph cannot clear custom details, a MITRE mapping or a
  # workspace this way: the rules_to_replace output names rules left with the first two.
  rule_bodies = {
    for k, r in local.rules : k => merge(
      {
        for bk, bv in {
          id             = k
          displayName    = try(tostring(r.raw.display_name), k)
          description    = try(coalesce(tostring(r.raw.description)), "")
          status         = try(lower(tostring(r.raw.status)), "enabled")
          queryCondition = { queryText = local.rule_query_text[k] }
          schedule       = { for sk, sv in { frequency = local.rule_frequency[k], lookback = local.rule_lookback[k] } : sk => sv if sv != null }
          detectionAction = {
            "@libredevops.settings" = local.setting_names[k]
            automatedActions        = merge(local.no_automated_actions, local.norm_automated_actions[k])
            incidentConfiguration   = local.norm_incident[k]
            organizationalScope = {
              for ok, ov in {
                deviceGroups             = try([for g in r.raw.device_groups : tostring(g)], [])
                logAnalyticsWorkspaceIds = try([for w in r.raw.log_analytics_workspace_ids : lower(tostring(w))], [])
              } : ok => ov if ok == "deviceGroups" || length(ov) > 0
            }
            alertTemplate = {
              for ak, av in {
                title              = coalesce(try(tostring(r.raw.alert.title), null), try(tostring(r.raw.display_name), null), k)
                description        = coalesce(try(tostring(r.raw.alert.description), null), try(tostring(r.raw.description), null), try(tostring(r.raw.display_name), null), k)
                severity           = try(lower(tostring(r.raw.alert.severity)), "medium")
                recommendedActions = try(coalesce(tostring(r.raw.alert.recommended_actions)), "")
                eventGroupingKind  = try(local.event_grouping_kinds[replace(lower(tostring(r.raw.alert.event_grouping_kind)), "/[ _-]/", "")], "alertPerEvent")
                customDetails      = can(keys(try(r.raw.alert.custom_details, 0))) ? r.raw.alert.custom_details : null
                # The service currently rejects more than one tactic per rule (live 400: "Only
                # one tactic is currently supported"), so only the FIRST authored tactic is sent;
                # authoring keeps the full list (the docs model tactics as a collection) and the
                # rules / mitre_coverage outputs report every authored tactic, ready to send them
                # all the day the API accepts them.
                tactics        = length(local.norm_mitre[k]) > 0 ? slice(local.norm_mitre[k], 0, 1) : null
                entityMappings = length(local.norm_entity_mappings[k]) > 0 ? local.norm_entity_mappings[k] : null
              } : ak => av if av != null
            }
          }
        } : bk => bv if bv != null
      },
      can(keys(try(r.raw.extra_body, 0))) ? r.raw.extra_body : {},
    ) if r.valid
  }
}

# ---- retries -------------------------------------------------------------------------------------
locals {
  # The provider looks for these in every answer from Graph, one that worked included, and that answer
  # holds the rule: one that looks for "timeout" would be created twice. So each has to come after a
  # status of 400 or more. One that names the RESPONSE itself is used as it is.
  retry = length(coalesce(var.retry_error_message_regex, [])) == 0 ? null : {
    error_message_regex = [
      for expression in var.retry_error_message_regex :
      strcontains(expression, "RESPONSE") ? expression : "(?s)RESPONSE [45][0-9]{2}: .*(?:${expression})"
    ]
  }
}
