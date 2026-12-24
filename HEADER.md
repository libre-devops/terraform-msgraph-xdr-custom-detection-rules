<!--
  Keep the title and badges OUTSIDE the centered <div>: the Terraform Registry's markdown renderer
  does not parse markdown inside an HTML block, so a # heading or [![badge]] in the div renders as
  literal text on the registry. Only the logo (HTML) goes in the div.
-->
<div align="center">
  <a href="https://libredevops.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://libredevops.org/assets/libre-devops-white.png">
      <img alt="Libre DevOps" src="https://libredevops.org/assets/libre-devops-black.png" width="300">
    </picture>
  </a>
</div>

# Terraform MSGraph XDR Custom Detection Rules

Microsoft Defender XDR **custom detection rules as code**: analysts author one YAML file per rule,
Terraform validates every field at plan time and deploys through the Microsoft Graph
`security/rules/detectionRules` API using the
[Microsoft/msgraph](https://registry.terraform.io/providers/Microsoft/msgraph/latest) provider.
A curated baseline ships in the box (the same catalog and engine shape as the Libre DevOps policy
and Sentinel workbook modules), and destructive automated response actions sit behind an explicit
gate.

[![CI](https://github.com/libre-devops/terraform-msgraph-xdr-custom-detection-rules/actions/workflows/ci.yml/badge.svg)](https://github.com/libre-devops/terraform-msgraph-xdr-custom-detection-rules/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/libre-devops/terraform-msgraph-xdr-custom-detection-rules?sort=semver&label=release)](https://github.com/libre-devops/terraform-msgraph-xdr-custom-detection-rules/releases/latest)
[![Terraform Registry](https://img.shields.io/badge/registry-libre--devops-7B42BC?logo=terraform&logoColor=white)](https://registry.terraform.io/namespaces/libre-devops)
[![License](https://img.shields.io/github/license/libre-devops/terraform-msgraph-xdr-custom-detection-rules)](./LICENSE)

---

## Deploy large sets in chunks of about 20 rules

Microsoft Graph limits how often one application can call the detection rules API: 1,500 reads and
300 lists an hour. Past that it refuses more until the hour is up, and an apply stops part way.
Creating, changing or deleting a rule takes about four reads, and a plan reads every rule in its
state.

So split a large set into chunks of about 20 rules, each with a state of its own. Here each chunk is
a folder and a Terraform workspace of the same name:

```
custom-detections/
  01/endpoint/...    20 rules
  02/identity/...    20 rules
  03/email/...       20 rules
```

```hcl
module "detection_rules" {
  source  = "libre-devops/xdr-custom-detection-rules/msgraph"
  version = "~> 4.1"

  custom_detections_dir = "${path.module}/custom-detections/${terraform.workspace}"
  exclusions_dir        = "${path.module}/exclusions/${terraform.workspace}"
  baseline_enabled      = terraform.workspace == "01"
}
```

```sh
for chunk in 01 02 03; do
  terraform workspace select -or-create "$chunk" && terraform apply || break
done
```

A plan then reads 20 rules instead of all of them, and an apply that stops holds up only its own
chunk.

- **Apply one chunk at a time.** Chunks that sign in as the same application share its hourly limit.
- **Keep each exclusion in its rule's chunk.** The plan fails if an exclusion names a rule that is
  not there.
- **Leave a rule in its chunk.** Moving it deletes the rule and creates it again; apply the chunk it
  leaves first.
- **Keeping one state?** Add about 20 rules for each apply.

The plan warns when a state holds more than 30 rules. Set `rule_count_warning` to another number, or
to `null` for no warning. It counts the rules in this state only, not what other applies have used of
the limit. In `terraform test` a warning fails the run, so set it to `null` there for a large set.

## Detections as code, analyst first

A detection engineer should review a detection the way a developer reviews code: one file, one
rule, one diff. This module makes that the deployment contract:

```
custom-detections/
  identity/
    impossible-travel-vpn-gap.yaml
  endpoint/
    certutil-remote-download.yaml
  email/
    forwarding-rule-to-external.yaml
```

Every `*.yaml` (or `*.yml`) under the directory you pass as `custom_detections_dir` becomes one
custom detection rule; the first level folder is its **category**, the analyst facing logical
grouping that also drives the `rules_by_category` and `mitre_coverage` outputs. A rule file looks
like this:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/libre-devops/terraform-msgraph-xdr-custom-detection-rules/main/schema/custom-detection.schema.json
display_name: Certutil used to download remote content
status: enabled            # enabled | disabled (default enabled)
frequency: PT3H            # PT0S (Continuous) | PT1H | PT3H | PT12H | PT24H
query: |
  DeviceProcessEvents
  | where FileName =~ "certutil.exe"
  | where ProcessCommandLine has_any ("urlcache", "-split") and ProcessCommandLine has "http"
  | project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, SHA256, ProcessCommandLine
alert:
  severity: medium         # informational | low | medium | high
  recommended_actions: Recover and detonate the downloaded content.
  mitre:
    - tactic: CommandAndControl
      techniques: [T1105]
  custom_details:
    CommandLine: ProcessCommandLine
  entity_mappings:
    hosts:
      - device_id_column: DeviceId
        name_column: DeviceName
    files:
      - sha256_column: SHA256
device_groups: [Workstations-Corp]   # optional scoping
```

The same schema works as HCL through `custom_rules` for rules a stack composes or generates, and
the module's own `catalog/` baseline uses it too: one validator, one normaliser, three sources,
**deployed simultaneously** (YAML directory, HCL rules and the baseline coexist in one call; rule
ids must be unique across all three, and the plan names any collision). Alongside the machine
schema, [`schema/custom-detection-reference.yaml`](./schema/custom-detection-reference.yaml) is
the annotated human companion: every field with its defaults, allowed values, and the live API
caveats, ready to copy from.

**Brownfield tenants adopt in two commands** (LibreDevOpsHelpers 2.6.0+):
`Export-LdoCustomDetectionRule -OutDir ./custom-detections` turns every hand made rule in the
tenant into these YAML files (server ids kept so plans line up; legacy shapes converted best
endeavours with TODO comments), then after a plan,
`Invoke-LdoTerraformGraphImportFromPlan -PlanJson ./plan.json` imports them all into state.

## Every field checked, every error named

The plan fails with **every** problem across **every** file in one message, each naming the
offending file and field: unknown attributes at any nesting level, missing required fields, enum
and format violations (severity, status, ISO 8601 schedule against `allowed_frequencies`,
`T1059.001` style technique ids, the 14 enterprise ATT&CK tactics), non list or non mapping shapes,
and duplicate rule ids across sources. The allowed shapes are extracted from the Graph beta
`$metadata` (all 17 entity mapping types, all 16 automated action groups) and mirrored in
`schema/custom-detection.schema.json`, so editors with yaml-language-server flag mistakes while the
analyst types, and CI can pre-check files with the same schema before Terraform runs.

Values are also **normalised on a best endeavours basis**, because analysts author these files:
keys stay strict (they are the schema contract editors autocomplete), values are forgiving.
`status`, `severity` and `isolation_type` are case insensitive; `frequency` and technique ids
uppercase themselves (`pt1h` becomes `PT1H`, `t1110` becomes `T1110`); tactics resolve case and
separator insensitively (`credential access`, `credential-access` and `CredentialAccess` all
deploy as `CredentialAccess`, and the British `DefenceEvasion` maps to the API's
`DefenseEvasion`). Truly unknown values still fail the plan with the canonical list named, and
the editor schema keeps nudging the canonical spellings.

Two advisory checks warn without failing: a query that does not visibly return `Timestamp` and
`ReportId` (custom detections must output them; rename projections can hide them from the token
scan), and a rule with no MITRE mapping (it would vanish from coverage reporting).

## Exclusions with a reason and an end date

Tuning a rule by editing its query loses why, who asked and when to look again in the diff. An
exclusion keeps them beside the values it leaves out, in a file under `exclusions_dir` (or in the
`exclusions` input), checked against `schema/exclusions.schema.json`:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/libre-devops/terraform-msgraph-xdr-custom-detection-rules/main/schema/exclusions.schema.json
exclusions:
  - kind: accounts                          # one of the entity_mappings groups
    values: [svc-backup@contoso.com]
    rules: [privileged-group-member-added]  # each by its id or file name, or ["*"]
    reason: The backup service adds itself to Backup Operators each night.
    expires: "2027-03-31"                   # the last day it applies (UTC)
    ticket: CHG0012345                      # optional
    columns: [TargetAccountUpn]             # optional: only these of the rule's mapped columns
```

Each value is compared, in any case, with every column the rule maps for that kind, or only those
`columns` names: narrow an account to the column that means what you want to leave out, since
leaving out the account a change was made to could hide an attacker adding it to a group. The
exclusions in force on a rule become one `where` on the end of its query, which a continuous rule
may use too, and the query is otherwise sent exactly as written. A value is text: quote a number,
and `yes`, `no`, `on` or `off`, which YAML reads here as true or false, or the plan fails:

```text
| where tolower(tostring(TargetAccountUpn)) !in (@"svc-backup@contoso.com")
```

The plan fails on an exclusion naming a rule there is not, or one that maps nothing of its kind,
like any other problem. One past its date is not applied from the first plan after it, and the
`exclusions_in_force` check warns of it, and of one within 30 days of it, so a lapse is a decision;
run a plan on a schedule so a lapsed exclusion stops applying when it should. The `exclusions`
output shows the line each tuned rule ends with, and `as_of` previews a later day.
[libre-devops-helpers](https://github.com/libre-devops/ldo-cli) runs the same line against a rule's
test cases offline (`ldo xdr detections test --exclusions`), so what is tested is what deploys: the
two meet the same shared cases (`tests/fixtures/shared/detection-exclusions.json`).

## The analyst's record of a rule

A rule file may carry a `metadata` block that is never sent to Graph: its owner, when to review it,
the licences it needs data from, its known false positives and its references, and attributes of
your own. The `rules` output carries it, and the `rules_reviewed` check warns of a rule past its
`review_by` date.

```yaml
metadata:
  owner: Identity team
  review_by: "2027-06-30"
  licences: [Microsoft Defender for Identity]
  false_positives:
    - A helpdesk engineer adding a user to a group during a joiners ticket.
  references:
    - https://attack.mitre.org/techniques/T1098/
```

## Built on the current API shape

Microsoft is removing the legacy detection rule properties on **2026-10-01** (`isEnabled`,
`detectorId`, `lastRunDetails`, `alertTemplate.category`, `mitreTechniques`, `impactedAssets`,
`responseActions`). This module never used them: it builds on `status`, `tactics` with nested
techniques, `entityMappings`, and `automatedActions` from day one. Custom detection rules are beta
only today, so `api_version` defaults to `beta`; it is a plain variable, so flip it to `v1.0` the
day Microsoft promotes the API, without waiting for a module release.

## Live API reality, encoded

The beta docs and the live service disagree in places; every divergence below was hit on a real
tenant and is now encoded in the module rather than left for you to find:

- **One tactic per rule.** The docs model `tactics` as a collection; the service 400s on more than
  one ("Only one tactic is currently supported"). Authoring keeps the full list, the body sends
  only the first tactic, and the `rules` / `mitre_coverage` outputs report everything authored,
  ready to send in full the day the API accepts it.
- **A technique must belong to its tactic.** Graph checks each technique against the rule's tactic
  only when the rule is created, so the plan and the query check both pass, then the create fails:
  400, "MITRE properties are invalid: Technique 'T1550' is not a valid parent technique under tactic
  'CredentialAccess'". Give the technique a `mitre` entry of its own, under a tactic ATT&CK gives it.
  Only the first entry is sent, so put the main tactic first.
- **Mail message mappings have a mandatory column combination.** Network message id, recipient and
  sender must map together (a lesser pair 400s with "at least one mandatory field combination");
  the validator enforces it and subject is recommended.
- **Deletion is eventually consistent.** The API accepts the delete, then the read path can keep
  returning the rule for many minutes (the portal shows the same lag), and the provider polls that
  read path before declaring success. The rule resource carries a 30 minute delete timeout and
  transient error retries by default (`timeouts`, `retry_error_message_regex`); parallel deletes
  share one lag window.
- **Calls are limited by the hour.** Past the limit Graph answers 429, "API calls quota exceeded!".
  The provider retries when the hour is up within ten minutes, so an apply can seem to hang, and
  fails with the 429 when it is longer. Besides
  [splitting the rules into chunks](#deploy-large-sets-in-chunks-of-about-20-rules), plan and apply
  as separate applications, since each has its own limit, and try changes live on a handful of
  rules. Hunting queries do not count towards it.
- **The list of rules lags.** Just after a create, the list can leave out rules that a read by id
  returns. To check what a run made or removed, read the rules by id, or wait a few minutes.
- **Portability is a catalog quality bar.** Catalog rules only use hunting tables that resolve in
  any Defender XDR tenant (Device*, Email*, Identity*, CloudApp*). Entra specific tables like
  `AadSignInEventsBeta` only resolve when that data flows into XDR, so a rule on them fails both
  remote validation and the create elsewhere; the in graph validation catches this before anything
  deploys, which is exactly its job.

## Automated response actions are a deliberate opt in

A detection rule can act on real assets when it fires: isolate devices, disable users, quarantine
files, delete mail. The module refuses any rule carrying `automated_actions`, from any source,
until the call sets `allow_automated_actions = true`, and the failure names the files. Turning the
gate on is a reviewed decision for the calling stack, never a side effect of dropping a file into a
folder.

Two of the sixteen actions are **retiring on 1 October 2026**, when Microsoft removes
`initiateInvestigationResponseAction` and `collectInvestigationPackageResponseAction` from the Graph
security API. That follows the retirement of standalone AIR on 1 September 2026 (MC1411577): AIR no
longer runs as a separate investigation experience, and standalone AIR investigation completion and
auto-closure events no longer occur. Both keys stay in the module until the removal date so a
currently valid config keeps working, and `checks.tf` warns on any rule that uses one rather than
failing it. Migrate `initiate_investigations` to `run_antivirus_scans`, which takes the same
`device_id_column` shape; `collect_investigation_packages` has no like-for-like successor, and
Microsoft points at `automatedAction` on `detectionAction`.

## The curated baseline

`baseline_enabled` (on by default) deploys the reviewed starter pack from `catalog/`, currently six
high signal, low noise rules across `endpoint/`, `identity/`, `email/` and `cloud-apps/` (Office
spawning encoded PowerShell, LSASS dump tooling, failed sign-in bursts, legacy authentication
sign-ins, delivered malware verdict mail, mass cloud app downloads). None carry automated actions.
Tune or drop each through `baseline_overrides` (disable, park in `status = disabled` tuning mode,
reschedule, retune severity, scope to device groups); the `baseline_catalog_keys` output lists the
keys. Rules deploy with client provided ids (the file name, unless the file sets `id`), so plans
are stable, and `id_prefix` namespaces everything a call owns for side by side deployments.

## Validation ladder (CI/CD)

1. **Editor**: yaml-language-server against `schema/custom-detection.schema.json` while typing.
2. **Plan**: this module's validator, offline, every field, every file, one aggregated failure.
3. **CI, local lint**: KQL syntax parsing (Kusto.Language) via the LibreDevOpsHelpers gate, fast
   feedback on pull requests before anything touches the tenant.
4. **Apply, in graph**: `remote_query_validation` (on by default) runs every rule's query against
   the tenant's real advanced hunting schema through the Graph v1.0 `security/runHuntingQuery`
   action, inside the Terraform graph and before the rule resource itself. Queries run **verbatim**
   by default (the endpoint caps result sizes server side); `remote_validation_append_take` can
   append a trailing `| take 1` for queries that tolerate it, off by default because appending an
   operator can interact badly with a query that already ends in one. The response schema (the
   query's output columns) is tracked in state, and a query change replaces its validation action,
   so re-validation happens exactly when a query changes. A missing table or column fails the
   apply with the rule named.
5. **Apply, the create**: the Graph detection rule create is the final authority (it validates the
   query and the required result columns server side).

## Permissions

| Path | Permission |
| ---- | ---------- |
| Deploy rules (app or delegated) | `CustomDetection.ReadWrite.All` |
| Remote query validation (in graph, default on; also usable from CI) | `ThreatHunting.Read.All` |

Delegated callers also need a Defender XDR role that manages detections (Security Administrator,
or unified RBAC **Detection tuning (Manage)**). The provider authenticates from the environment
(Azure CLI locally, OIDC in CI) like the azuread provider.

## Outputs made for a SOC

`mitre_coverage` rolls the authored tactics and techniques up into ATT&CK coverage per rule ids,
ready for a coverage report or workbook; `rules_by_category` and `rules` expose the analyst view;
`ids` / `ids_zipmap` follow the estate composition conventions.

## Terraform policy

[`policies`](./policies) holds [Terraform policies](https://developer.hashicorp.com/terraform/policy) for
the resources this module manages. In an HCP Terraform or Terraform Enterprise policy set they check
every plan, whichever module or resource block a resource comes from.

| Policy | Resource | What it asks for |
|--------|----------|------------------|
| `detection_rule_only_alerts` | `msgraph_resource` | Give the rule no `automatedActions`, so that it cannot isolate a device, disable a user or delete mail by itself. Ignore this for a rule whose actions somebody has reviewed (`allow_automated_actions` in the Libre DevOps module). |

They warn and never stop a run, and the module works the same without them. To use them, copy the
folder at a release tag into the repository behind your policy set, and raise `enforcement_level` on
the ones that should stop a run. They need Terraform 1.17 or later. `just policy` checks them with
[`tfpolicy`](https://developer.hashicorp.com/terraform/policy/install), and the
[Terraform policy standards](https://libredevops.org/docs/documents/terraform-policy-standards) say how
they are written.
