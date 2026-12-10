# -------------------------------------------------------------------------------------------------
# Exclusions: values a rule should not alert on, kept apart from its query with the reason and the
# day they expire. Each exclusion in force becomes one where on the end of the query of every rule
# it applies to. libre-devops-helpers' `ldo xdr detections test --exclusions` runs the same line
# against a rule's test cases, so what is tested is what deploys: both meet the cases in
# tests/fixtures/shared/detection-exclusions.json, copied from that project.
# -------------------------------------------------------------------------------------------------
locals {
  exclusion_keys     = ["kind", "values", "rules", "reason", "expires", "ticket", "columns"]
  exclusion_required = ["kind", "values", "rules", "reason", "expires"]

  exclusion_files = var.exclusions_dir != null ? sort(fileset(var.exclusions_dir, "**/*.{yaml,yml}")) : []

  exclusion_documents = [
    for f in local.exclusion_files : {
      file = "${var.exclusions_dir}/${f}"
      raw  = try(yamldecode(file("${var.exclusions_dir}/${f}")), "__YAML_PARSE_ERROR__")
    }
  ]

  v_exclusion_files = [
    for d in local.exclusion_documents :
    "${d.file}: not readable as a YAML mapping holding an exclusions list"
    if !can(concat(d.raw.exclusions, []))
  ]

  # Every entry from every source, read leniently: a value of the wrong shape reads as empty, and
  # the problems below name it, so evaluation never crashes before the schema guard reports.
  # yamldecode writes a date as an RFC 3339 time (2027-03-31T00:00:00Z), so expires keeps its day.
  exclusion_entries = [
    for e in concat(
      flatten([
        for d in local.exclusion_documents : [
          for i, x in try(concat(d.raw.exclusions, []), []) : { source = "${d.file}: exclusions[${i}]", raw = x }
        ]
      ]),
      [for i, x in var.exclusions : { source = "exclusions[${i}]", raw = x }],
      ) : merge(e, {
        is_map  = can(keys(e.raw))
        has     = can(keys(e.raw)) ? keys(e.raw) : []
        kind    = try(tostring(e.raw.kind), "")
        values  = try([for v in e.raw.values : v == null ? "" : tostring(v)], [])
        rules   = try([for r in e.raw.rules : r == null ? "" : tostring(r)], [])
        columns = try([for c in e.raw.columns : c == null ? "" : tostring(c)], [])
        # Each list holding something that is not text: yamldecode reads an unquoted yes, no, on
        # or off as true or false, and 12 as a number, and the text either would be turned into
        # is not what was written.
        not_text = [
          for lk in ["values", "rules", "columns"] : lk
          if !alltrue([for v in try(concat(e.raw[lk], []), []) : v == null || startswith(jsonencode(v), "\"")])
        ]
        expires = try(tostring(e.raw.expires), "")
        day     = substr(try(tostring(e.raw.expires), ""), 0, min(10, length(try(tostring(e.raw.expires), ""))))
    })
  ]

  exclusion_problems = [
    for e in local.exclusion_entries : !e.is_map ? ["${e.source}: an exclusion must be a mapping of ${join(", ", local.exclusion_keys)}"] : concat(
      [for uk in setsubtract(e.has, local.exclusion_keys) : "${e.source}: unknown attribute ${uk} (allowed: ${join(", ", local.exclusion_keys)})"],
      [for rk in local.exclusion_required : "${e.source}: required attribute ${rk} is missing" if !contains(e.has, rk)],
      contains(e.has, "kind") && !contains(keys(local.entity_mapping_keys), e.kind) ? ["${e.source}: kind ${e.kind} is not an entity mapping group (allowed: ${join(", ", sort(keys(local.entity_mapping_keys)))})"] : [],
      [for lk in e.not_text : "${e.source}: ${lk} must be text: quote a number, and yes, no, on or off, which YAML reads as true or false"],
      contains(e.has, "values") && !contains(e.not_text, "values") && (length(e.values) == 0 || anytrue([for v in e.values : trimspace(v) == "" || strcontains(v, "\n") || strcontains(v, "\r")])) ? ["${e.source}: values must be a non empty list of non empty values, each on one line"] : [],
      contains(e.has, "rules") && !contains(e.not_text, "rules") && (length(e.rules) == 0 || anytrue([for r in e.rules : trimspace(r) == ""])) ? ["${e.source}: rules must be a non empty list of rule ids or file names, or [\"*\"] for every rule"] : [],
      contains(e.rules, "*") && length(e.rules) > 1 ? ["${e.source}: rules \"*\" means every rule: write it alone"] : [],
      contains(e.has, "reason") && trimspace(try(tostring(e.raw.reason), "")) == "" ? ["${e.source}: reason must be a non empty string"] : [],
      contains(e.has, "expires") && !(can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}(T00:00:00Z)?$", e.expires)) && can(formatdate("YYYY", "${e.day}T00:00:00Z"))) ? ["${e.source}: expires ${e.expires} must be a date such as 2027-03-31"] : [],
      contains(e.has, "ticket") && trimspace(try(tostring(e.raw.ticket), "")) == "" ? ["${e.source}: ticket must be a non empty string"] : [],
      contains(e.has, "columns") && !contains(e.not_text, "columns") && (length(e.columns) == 0 || anytrue([for c in e.columns : !can(regex("^[A-Za-z_][A-Za-z0-9_]*$", c))])) ? ["${e.source}: columns must be a non empty list of column names"] : [],
    )
  ]

  exclusions_read = [for i, e in local.exclusion_entries : e if length(local.exclusion_problems[i]) == 0]

  # A rule is named by its id as the module keys it (before id_prefix) or by its file name.
  exclusion_rule_names = { for k, r in local.rules : k => distinct([r.base_key, r.slug]) }
  exclusion_all_names  = distinct(flatten(values(local.exclusion_rule_names)))

  # The columns each rule maps, by entity mapping group.
  rule_entity_columns = {
    for k, r in local.rules : k => {
      for g, items in(can(keys(try(r.raw.alert.entity_mappings, 0))) ? r.raw.alert.entity_mappings : {}) :
      g => distinct(flatten([
        for it in try(concat(items, []), []) : [
          for ck, cv in(can(keys(it)) ? it : {}) : try(tostring(cv), "")
          if endswith(ck, "_column") && trimspace(try(tostring(cv), "")) != ""
        ]
      ]))
    } if r.valid
  }

  # For each exclusion read, each rule it applies to, with the columns of that rule it compares.
  exclusion_targets = [
    for e in local.exclusions_read : {
      for k, names in local.exclusion_rule_names : k => [
        for c in lookup(lookup(local.rule_entity_columns, k, {}), e.kind, []) : c
        if length(e.columns) == 0 || contains(e.columns, c)
      ] if contains(e.rules, "*") || length(setintersection(toset(e.rules), toset(names))) > 0
    }
  ]

  v_exclusion_rules = flatten([
    for i, e in local.exclusions_read : contains(e.rules, "*") ? (
      anytrue([for k, columns in local.exclusion_targets[i] : length(columns) > 0]) ? [] : ["${e.source}: no rule maps ${length(e.columns) > 0 ? join(" or ", e.columns) : "a column"} as one of its ${e.kind}"]
      ) : [
      for name in e.rules : (
        contains(local.exclusion_all_names, name)
        ? "${e.source}: ${name} does not map ${length(e.columns) > 0 ? join(" or ", e.columns) : "a column"} as one of its ${e.kind}, so nothing would be left out"
        : "${e.source}: no rule is named ${name}, by its id or its file name"
      )
      if !anytrue([for k, columns in local.exclusion_targets[i] : length(columns) > 0 && contains(local.exclusion_rule_names[k], name)])
    ]
  ])

  v_exclusions = concat(local.v_exclusion_files, flatten(local.exclusion_problems), local.v_exclusion_rules)

  # In force through the end of its day (UTC): a day passed is not applied from the next plan on.
  as_of          = var.as_of != null ? "${var.as_of}T00:00:00Z" : plantimestamp()
  exclusion_ends = [for e in local.exclusions_read : timeadd("${e.day}T00:00:00Z", "24h")]

  exclusions_in_force = [for i, e in local.exclusions_read : i if timecmp(local.as_of, local.exclusion_ends[i]) < 0]
  exclusions_expired  = [for i, e in local.exclusions_read : "${e.source} (expired ${e.day})" if !contains(local.exclusions_in_force, i)]
  exclusions_expiring = [
    for i, e in local.exclusions_read : "${e.source} (expires ${e.day})"
    if contains(local.exclusions_in_force, i) && timecmp(timeadd(local.as_of, "720h"), "${e.day}T00:00:00Z") >= 0
  ]

  # Each exclusion's values as Kusto's tolower lowers them, which is what the line compares
  # them with: each character on its own, and the dotted capital I (U+0130) kept, where lower()
  # writes an i for it and the value would never match.
  exclusion_values_lowered = [
    for e in local.exclusions_read : [
      for v in e.values : join("\u0130", [for part in split("\u0130", v) : lower(part)])
    ]
  ]

  # Each rule's values to leave out, by column: lowered, since the line compares in any case.
  rule_excluded_values = {
    for k, r in local.rules : k => {
      for pair in flatten([
        for i in local.exclusions_in_force : [
          for c in lookup(local.exclusion_targets[i], k, []) : { column = c, values = local.exclusion_values_lowered[i] }
        ]
      ]) : pair.column => pair.values...
    }
  }

  # Each column once, in order of name, each with its values in order, as verbatim strings.
  rule_exclusion_where = {
    for k, by_column in local.rule_excluded_values : k => length(by_column) == 0 ? "" : format("| where %s", join(" and ", [
      for c in sort(keys(by_column)) : format("tolower(tostring(%s)) !in (%s)", c, join(", ", [
        for v in sort(distinct(flatten(by_column[c]))) : format("@\"%s\"", replace(v, "\"", "\"\""))
      ]))
    ]))
  }

  # The query each rule deploys: its own, unchanged when no exclusion applies, and otherwise with
  # its trailing space trimmed and the line on its own line after it.
  rule_query_text = {
    for k, r in local.rules : k => (
      lookup(local.rule_exclusion_where, k, "") == ""
      ? try(tostring(r.raw.query), "")
      : "${replace(try(tostring(r.raw.query), ""), "/\\s+$/", "")}\n${local.rule_exclusion_where[k]}"
    )
  }
}

locals {
  rules_due_review = [
    for k, r in local.rules : "${r.file} (review by ${substr(tostring(r.raw.metadata.review_by), 0, 10)})"
    if r.valid && can(formatdate("YYYY", "${substr(try(tostring(r.raw.metadata.review_by), ""), 0, 10)}T00:00:00Z"))
    && try(timecmp(local.as_of, timeadd("${substr(tostring(r.raw.metadata.review_by), 0, 10)}T00:00:00Z", "24h")) >= 0, false)
  ]
}
