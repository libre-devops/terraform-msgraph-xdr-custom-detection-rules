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
  version = "~> 4.3"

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

**Brownfield tenants adopt in two commands** (LibreDevOpsHelpers 3.8.1 or later):
`Export-LdoCustomDetectionRule -OutDir ./custom-detections` turns every hand made rule in the
tenant into these YAML files (server ids kept so plans line up; legacy shapes converted best
endeavours with TODO comments), then after a plan,
`Invoke-LdoTerraformGraphImportFromPlan -PlanJson ./plan.json` imports them all into state.
An older export leaves `lookback`, event and alert grouping and the workspace out of the files, and
the first apply then [sets them back to the defaults](#taking-a-setting-out-of-a-rule-clears-it).

## Every field checked, every error named

The plan fails with **every** problem across **every** file in one message, each naming the
offending file and field: unknown attributes at any nesting level, missing required fields, enum
and format violations (severity, status, ISO 8601 schedule against `allowed_frequencies`,
`T1059.001` style technique ids, the 14 enterprise ATT&CK tactics), non list or non mapping shapes,
and duplicate rule ids across sources. The allowed shapes are extracted from the Graph beta
`$metadata` (all 20 entity mapping types, all 16 automated action groups) and mirrored in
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

## How far back a rule looks and how its alerts are grouped

```yaml
frequency: PT1H
lookback: P7D                          # from the frequency to P30D
alert:
  event_grouping_kind: singleAlert     # one alert for all the events of a run
incident:
  is_excluded_from_incident_correlation: false
  alert_grouping:                      # joins this rule's alerts into one incident
    lookback_duration: PT5H            # alerts this close together, from PT5M to P7D
    matching_method: selected          # allEntities | ruleOnly | selected
    group_by_entities: [hosts]         # from the rule's own entity_mappings
    group_by_custom_fields: [CommandLine]   # from its own custom_details
```

- **`lookback`** is for rules that read only Microsoft Sentinel data. Defender uses the frequency's
  own for a rule that reads Defender XDR data: 4 hours for an hourly rule, then 12 hours, 48 hours
  and 30 days. A Sentinel rule may also run at another interval, such as `PT30M`, once
  `allowed_frequencies` lists it; give it a `lookback` too.
- **`alert_grouping`** is in preview in Defender. Without the block, each alert goes through
  Defender's own correlation only.
- **`log_analytics_workspace_ids`** picks the Sentinel workspace a rule reads. Graph takes one, and
  uses the tenant's primary workspace when a new rule names none.

## Taking a setting out of a rule clears it

Graph keeps whatever an update leaves out. The module therefore sends every setting, and one that a
rule does not give goes as its default:

| Not in the rule | What Defender gets |
| --- | --- |
| `automated_actions`, or one of them | no such action |
| `description`, `alert.recommended_actions` | empty |
| `alert.event_grouping_kind` | an alert for each event |
| `incident` | automatic correlation, no alert grouping |
| `device_groups` | no device groups |
| `lookback` | the frequency's own |

A change made in the portal to any of these shows in the next plan, a response action added by hand
included.

An update cannot clear these, whatever it sends:

- **Custom details and the MITRE mapping**, when a rule gives none at all any more. The
  `rules_to_replace` output names such rules. Replacing one clears it, and the new rule runs at once
  over the past 30 days:

  ```sh
  terraform apply -replace='module.detection_rules.msgraph_resource.detection_rules["my-rule"]'
  ```

- **The Sentinel workspace.** Name the other workspace instead of taking the setting out.

Clearing `device_groups` is untested: the tenant used for testing has no device groups.

### Upgrading from 4.2 or earlier

Up to 4.2, a setting taken out of a rule stayed in Defender, response actions included, and the plan
said "No changes". So:

- The first plan changes every rule once, in place. It clears what earlier changes left behind.
- Settings made by hand in the portal go back to the defaults above, so put the ones to keep in the
  rule first. The first plan does not show what Defender has for a setting the state did not hold.
  Look at device groups most of all: without them a rule, and its response actions, cover every device.
- The `Microsoft/msgraph` provider must be 0.5.0 or later (`terraform init -upgrade`): before it, a
  change to one entity mapping or action dropped the others.
- A rule with `frequency: PT24H` no longer shows a change on every plan.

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

The module uses none of the legacy detection rule properties whose removal Microsoft announced for
1 October 2026 (`isEnabled`, `detectorId`, `lastRunDetails`, `alertTemplate.category`,
`mitreTechniques`, `impactedAssets`, `responseActions`): it builds on `status`, `tactics` with nested
techniques, `entityMappings` and `automatedActions`.

`api_version` defaults to `beta`. `v1.0` stores every setting too, but leaves the newer ones out of
its answers: `lookback`, event and alert grouping, and the newer entity kinds and columns. With
`v1.0`, a change made to one of those in the portal does not show in a plan.

## Live API reality, encoded

The beta docs and the live service disagree in places; every divergence below was hit on a real
tenant and is now encoded in the module rather than left for you to find:

- **One tactic per rule.** The docs model `tactics` as a collection; the service 400s on more than
  one ("Only one tactic is currently supported"). Authoring keeps the full list, the body sends
  only the first tactic, and the `rules` / `mitre_coverage` outputs report everything authored,
  ready to send in full the day the API accepts it.
- **An update can be accepted and not stored.** Graph answers 200, with the new values in its answer,
  to a `lookback` shorter than the frequency or over 30 days, and to alerts grouped by an entity or a
  detail the rule does not have. The rule stays as it was, and later changes to it are not stored
  either until the value is put right; the next plan then shows them again. The plan refuses these
  values. Should some other change come back plan after plan, look for a value Graph does not accept.
- **The provider overlooks a name taken out of a block.** When all that changes is that a custom
  detail, an entity group or an action is gone, the provider sends nothing and reports success. The
  body therefore carries those names in an annotation, `@libredevops.settings`, which Graph ignores
  and does not keep.
- **Durations read back in another spelling.** `PT24H` comes back as `P1D`, and `PT90M` as `PT1H30M`.
  The module sends Graph's spelling, or every plan would show a change.
- **A technique must belong to its tactic.** Graph checks each technique against the rule's tactic
  only when it creates or updates the rule, so the plan and the query check both pass, then the apply
  fails:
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

Two of the sixteen actions are **being retired**: Microsoft announced that
`initiateInvestigationResponseAction` and `collectInvestigationPackageResponseAction` would leave the
Graph security API on 1 October 2026. That follows the retirement of standalone AIR on 1 September
2026 (MC1411577): AIR no longer runs as a separate investigation experience, and standalone AIR
investigation completion and auto-closure events no longer occur. Graph still took both on
24 December 2026, so both keys stay in the module, and `checks.tf` warns on any rule that uses one
rather than failing it. Migrate `initiate_investigations` to `run_antivirus_scans`, which takes the same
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
`rules_to_replace` names the rules an update [cannot fully clear](#taking-a-setting-out-of-a-rule-clears-it);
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

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.9.0, < 2.0.0 |
| <a name="requirement_msgraph"></a> [msgraph](#requirement\_msgraph) | >= 0.5.0, < 1.0.0 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_msgraph"></a> [msgraph](#provider\_msgraph) | >= 0.5.0, < 1.0.0 |
| <a name="provider_terraform"></a> [terraform](#provider\_terraform) | n/a |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [msgraph_resource.detection_rules](https://registry.terraform.io/providers/Microsoft/msgraph/latest/docs/resources/resource) | resource |
| [msgraph_resource_action.validate_queries](https://registry.terraform.io/providers/Microsoft/msgraph/latest/docs/resources/resource_action) | resource |
| [terraform_data.schema_guard](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_allow_automated_actions"></a> [allow\_automated\_actions](#input\_allow\_automated\_actions) | Gate for automated response actions. Automated actions run against real assets when a rule fires<br/>(isolate a device, disable a user, quarantine a file, delete mail, and so on), so no rule from any<br/>source (baseline, YAML directory, or custom\_rules) may carry an automated\_actions block until this<br/>is explicitly set true. The plan fails, naming the offending files, when a rule declares actions<br/>while the gate is off. Turning the gate on is a deliberate, reviewed decision for the calling stack. | `bool` | `false` | no |
| <a name="input_allowed_frequencies"></a> [allowed\_frequencies](#input\_allowed\_frequencies) | The ISO 8601 durations a rule's `frequency` may use. Defaults to the schedules Defender XDR custom<br/>detections support: every 1, 3, 12, or 24 hours (PT1H, PT3H, PT12H, PT24H, with P1D accepted as the<br/>24 hour spelling) plus PT0S for Continuous (near real time). Narrow this list to enforce an<br/>organisational floor (for example, forbid Continuous), or extend it for rules that read only<br/>Microsoft Sentinel data, which can run at other intervals (such as PT30M); give those a lookback too. | `list(string)` | <pre>[<br/>  "PT0S",<br/>  "PT1H",<br/>  "PT3H",<br/>  "PT12H",<br/>  "PT24H",<br/>  "P1D"<br/>]</pre> | no |
| <a name="input_api_version"></a> [api\_version](#input\_api\_version) | Microsoft Graph API version used for every detection rule call. v1.0 stores every setting the module<br/>sends, but does not return the newer ones (the look-back, event and alert grouping, the newer entity<br/>kinds and columns), so only beta shows a change made to one of those outside Terraform. | `string` | `"beta"` | no |
| <a name="input_as_of"></a> [as\_of](#input\_as\_of) | The day (YYYY-MM-DD, UTC) the plan judges dates on, instead of its own time: which exclusions are in<br/>force, and which rules are past their metadata.review\_by. For tests, and to preview which<br/>exclusions will have lapsed by a date. Null uses plantimestamp(). | `string` | `null` | no |
| <a name="input_baseline_enabled"></a> [baseline\_enabled](#input\_baseline\_enabled) | Deploy the curated baseline detections shipped in this module's catalog/ directory (the same shape<br/>as the policy module's baseline: calling the module gets a reviewed starter pack for free). Each<br/>baseline rule is a YAML file under catalog/<category>/ and can be tuned or dropped per rule through<br/>baseline\_overrides. Set false to deploy only your own rules. | `bool` | `true` | no |
| <a name="input_baseline_overrides"></a> [baseline\_overrides](#input\_baseline\_overrides) | Per rule tuning of the baseline, keyed by the baseline rule id (the id field in the catalog YAML,<br/>which defaults to the file name; the baseline\_catalog\_keys output lists every key). Recognised<br/>attributes per entry, all optional:<br/><br/>- enabled (bool): false drops the rule entirely.<br/>- status (string): enabled or disabled, overriding the catalog value (deploy a rule in a disabled,<br/>  tuning-mode state without forking the catalog).<br/>- frequency (string): override the schedule (validated against allowed\_frequencies).<br/>- lookback (string): override how far back each run looks (from the frequency to P30D).<br/>- severity (string): override the alert severity.<br/>- device\_groups (list(string)): scope the rule to specific device groups.<br/><br/>Unknown keys, and keys that match no baseline rule, fail the plan. | `any` | `{}` | no |
| <a name="input_custom_detections_dir"></a> [custom\_detections\_dir](#input\_custom\_detections\_dir) | Root directory of analyst authored detection rules, picked up per file: every *.yaml or *.yml under<br/><dir>/<category>/ becomes one custom detection rule, and the first level folder name is the rule's<br/>category (its logical grouping for humans and for the mitre\_coverage / rules\_by\_category outputs).<br/>Files directly in the root land in the "uncategorised" category. Each file follows the schema in<br/>schema/custom-detection.schema.json (every field is validated at plan time with the offending file<br/>named). Null deploys no directory rules. | `string` | `null` | no |
| <a name="input_custom_rules"></a> [custom\_rules](#input\_custom\_rules) | Detection rules authored directly in HCL, keyed by rule id, using exactly the same schema as the<br/>YAML files (display\_name, query, frequency, lookback, alert {severity, mitre, entity\_mappings, ...},<br/>device\_groups, automated\_actions, incident, extra\_body; a category attribute is also accepted since<br/>HCL rules have no folder to derive it from). YAML files are the analyst path; this input exists for rules<br/>that are generated or composed by the calling stack. Validated by the same engine as the files. | `any` | `{}` | no |
| <a name="input_exclusions"></a> [exclusions](#input\_exclusions) | Exclusions authored in HCL, in the same shape as the entries of an exclusions\_dir file: a list of<br/>{kind, values, rules, reason, expires, ticket (optional), columns (optional)}. See exclusions\_dir. | `any` | `[]` | no |
| <a name="input_exclusions_dir"></a> [exclusions\_dir](#input\_exclusions\_dir) | Root directory of exclusion files: every *.yaml or *.yml under it holds an exclusions: list, each<br/>entry naming an entity kind (one of the entity\_mappings groups, such as accounts or hosts), the<br/>values to leave out, the rules it applies to (each by its id or its file name, or ["*"] for every<br/>rule that maps that kind), a reason, and the day it expires (YYYY-MM-DD, UTC), with a ticket and<br/>the columns to narrow it to optional. Each exclusion in force becomes one line on the end of the<br/>query of every rule it applies to:<br/><br/>  \| where tolower(tostring(TargetAccountUpn)) !in (@"svc-backup@contoso.com")<br/><br/>comparing each value, in any case, with every column the rule maps for that kind (or those of them<br/>columns names). An exclusion past its date is no longer applied from the next plan, which a check<br/>warns of. Follows schema/exclusions.schema.json; null reads no files. | `string` | `null` | no |
| <a name="input_hunting_api_version"></a> [hunting\_api\_version](#input\_hunting\_api\_version) | Microsoft Graph API version for the remote query validation calls (security/runHuntingQuery).<br/>Defaults to v1.0, where the hunting API is generally available; independent of api\_version because<br/>the detection rule API and the hunting API promote separately. | `string` | `"v1.0"` | no |
| <a name="input_id_prefix"></a> [id\_prefix](#input\_id\_prefix) | Optional prefix prepended to every rule id (baseline and custom), namespacing the rules this module<br/>call owns, for example per environment or per stack ("soc-dev-"). The rule id is client provided on<br/>create and doubles as the Terraform key, so the prefix keeps parallel deployments from colliding.<br/>Null applies no prefix. | `string` | `null` | no |
| <a name="input_remote_query_validation"></a> [remote\_query\_validation](#input\_remote\_query\_validation) | Run every rule's KQL against the tenant through the Graph runHuntingQuery action inside the<br/>Terraform graph, before the rule is created or updated. This proves tables and columns against the<br/>real advanced hunting schema server side (queries run verbatim by default; see<br/>remote\_validation\_append\_take), and the response schema (the query's output columns) is tracked in<br/>state. A query change replaces<br/>its validation action, so re-validation happens exactly when a query changes. The applying<br/>principal needs ThreatHunting.Read.All; set false to opt out (for example, a principal with only<br/>CustomDetection.ReadWrite.All). | `bool` | `true` | no |
| <a name="input_remote_validation_append_take"></a> [remote\_validation\_append\_take](#input\_remote\_validation\_append\_take) | Append a trailing "\| take 1" to each remote validation query. Off by default on purpose: appending<br/>an operator can interact badly with queries that already end in a take or limit, or whose final<br/>operator matters, so the default runs every query verbatim and relies on the hunting endpoint's own<br/>server side result caps. Enable it deliberately when your queries tolerate a trailing take and you<br/>want validation to return as little data as possible. | `bool` | `false` | no |
| <a name="input_remote_validation_timespan"></a> [remote\_validation\_timespan](#input\_remote\_validation\_timespan) | ISO 8601 timespan the remote validation queries look back over. Validation needs schema soundness,<br/>not data, so the default PT1H keeps the scanned window (and the tenant load) minimal; widen it if<br/>you want validation to double as a smoke test over real data. | `string` | `"PT1H"` | no |
| <a name="input_retry_error_message_regex"></a> [retry\_error\_message\_regex](#input\_retry\_error\_message\_regex) | Regular expressions the provider retries on when a Graph call fails, applied to the detection rule<br/>resource and the validation actions. Transient service noise is retried by default; the provider<br/>retries matching errors with backoff until the operation timeout bounds it (the provider exposes no<br/>retry count knob, so the timeout is the ceiling). Set null to disable retries. | `list(string)` | <pre>[<br/>  "(?i)too many requests",<br/>  "(?i)service unavailable",<br/>  "(?i)internal server error",<br/>  "(?i)timeout",<br/>  "(?i)temporarily unavailable"<br/>]</pre> | no |
| <a name="input_rule_count_warning"></a> [rule\_count\_warning](#input\_rule\_count\_warning) | Warn when one state holds more than this many rules, baseline included, since creating or changing a<br/>large set together can use up Microsoft Graph's hourly limit on the detection rules API. The default<br/>leaves room for a chunk of about 20 rules plus the baseline. Null turns the warning off, for example<br/>once a large set is deployed and only a few rules change at a time. | `number` | `30` | no |
| <a name="input_timeouts"></a> [timeouts](#input\_timeouts) | Operation timeouts for the detection rule resource. Deletion is EVENTUALLY CONSISTENT server side<br/>(proven live: the API accepts the delete, then the provider polls the read path, which can keep<br/>returning the rule for many minutes; the portal shows the same lag), so the delete default is 30<br/>minutes; deletes run in parallel, so a destroy shares one lag window rather than paying it per<br/>rule. Transient errors retry per retry\_error\_message\_regex. | <pre>object({<br/>    create = optional(string, "10m")<br/>    delete = optional(string, "30m")<br/>    read   = optional(string, "5m")<br/>    update = optional(string, "10m")<br/>  })</pre> | `{}` | no |
| <a name="input_update_method"></a> [update\_method](#input\_update\_method) | HTTP method for in place rule updates. PATCH, the API's only supported update method (PUT 405s,<br/>proven live). One misleading failure mode to know: a PATCH against a rule that was deleted but is<br/>still served by a stale read replica fails with "The DisplayName field is required", because the<br/>service validates the payload as a create; the fix is state surgery on the ghost, not a method<br/>change (see the state-surgery workflow). | `string` | `"PATCH"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_baseline_catalog_keys"></a> [baseline\_catalog\_keys](#output\_baseline\_catalog\_keys) | Every baseline rule id in this module's catalog (the keys baseline\_overrides accepts), whether or not the baseline is enabled. |
| <a name="output_exclusions"></a> [exclusions](#output\_exclusions) | Exclusions as this plan applies them: the line each tuned rule's query ends with, by rule id, and the exclusions past their date that are no longer applied. |
| <a name="output_ids"></a> [ids](#output\_ids) | Map of rule id to the Graph detection rule id (client provided, so normally identical; kept as a map for composition symmetry with the estate). |
| <a name="output_ids_zipmap"></a> [ids\_zipmap](#output\_ids\_zipmap) | Map of rule id to {name, id} for easy composition, matching the estate wide zipmap convention. |
| <a name="output_mitre_coverage"></a> [mitre\_coverage](#output\_mitre\_coverage) | ATT&CK coverage rolled up from the authored mitre blocks: tactics and techniques each map to the rule ids that cover them. Feeds the coverage report and workbooks. |
| <a name="output_rules"></a> [rules](#output\_rules) | Metadata for every deployed rule: display name, category, source (baseline, custom\_detections\_dir, or custom\_rules), the file it came from, status, schedule, severity, its MITRE tactics and techniques, and the analyst's own metadata block (owner, review\_by and the rest), if it has one. |
| <a name="output_rules_by_category"></a> [rules\_by\_category](#output\_rules\_by\_category) | Rule ids grouped by category (the analyst facing logical separation: the first level folder for file rules, the category attribute or "custom" for HCL rules). |
| <a name="output_rules_to_replace"></a> [rules\_to\_replace](#output\_rules\_to\_replace) | Ids of rules that still have custom details or a MITRE mapping in Defender that their file no longer gives. Graph cannot clear either in an update: replace these rules (terraform apply -replace), or give them new ones. Empty is the healthy state. |
| <a name="output_rules_using_retired_actions"></a> [rules\_using\_retired\_actions](#output\_rules\_using\_retired\_actions) | Files of any rule still using an investigation response action whose removal from the Graph security API Microsoft announced for 2026-10-01 (initiate\_investigations, collect\_investigation\_packages). Empty is the healthy state; surface it in a calling stack to track the migration. checks.tf warns on the same list. |
<!-- END_TF_DOCS -->
