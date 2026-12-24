module "detection_rules" {
  source = "../.."

  # The maximum surface: the curated baseline with per rule tuning, analyst YAML rules from the
  # directory (including one that demonstrates the gated automated actions), an HCL authored rule,
  # and an id prefix namespacing everything this call owns.
  custom_detections_dir = "${path.module}/custom-detections"
  id_prefix             = "ldo-"

  # Exclusions name rules by their own id or file name, before id_prefix; each has a reason and
  # the last day it applies, after which the next plan stops applying it.
  exclusions_dir = "${path.module}/exclusions"

  # Warn when this state holds more rules than this, before an apply of them all can use up Graph's
  # hourly limit. Null turns it off, for example once a large set is deployed.
  rule_count_warning = 30

  # The automated actions gate is a deliberate opt in; the only rule using it here is disabled and
  # matches nothing, so a live apply stays inert while proving the whole shape end to end.
  allow_automated_actions = true

  baseline_overrides = {
    # Tuning mode: keep the rule deployed but switched off while thresholds are reviewed.
    mass-file-download-by-user = { status = "disabled" }

    # Quieter schedule and severity for a noisy estate.
    legacy-authentication-successful-signin = {
      frequency = "PT24H"
      severity  = "low"
    }
  }

  # HCL authored rules use exactly the same schema as the YAML files; this path exists for rules a
  # stack composes or generates. The category attribute stands in for the folder name.
  custom_rules = {
    hcl-authored-signin-canary = {
      category     = "identity"
      display_name = "HCL authored canary (never matches)"
      frequency    = "PT24H"
      # IdentityLogonEvents resolves in any XDR tenant's hunting schema; the Entra specific
      # AadSignInEventsBeta does not (proven live), and portability is the catalog quality bar.
      query = "IdentityLogonEvents | where AccountUpn == \"ldo-never@example.invalid\" | project Timestamp, ReportId, AccountUpn, IPAddress"

      alert = {
        severity            = "informational"
        event_grouping_kind = "singleAlert" # one alert for all the events of a run
        mitre               = [{ tactic = "InitialAccess", techniques = ["T1078"] }]

        entity_mappings = {
          accounts = [{ upn_column = "AccountUpn" }]
          ips      = [{ address_column = "IPAddress" }]
        }
      }
    }
  }
}
