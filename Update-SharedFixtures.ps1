#Requires -Version 7.2
<#
.SYNOPSIS
    Rewrite the tests that pin this module's exclusions to the cases shared with libre-devops-helpers.

.DESCRIPTION
    tests/fixtures/shared/detection-exclusions.json is copied from libre-devops-helpers
    (tests/fakes/shared/ in ldo-cli), whose `ldo xdr detections test --exclusions` appends the same
    line to a rule's query as this module does. Copy a new version of it there, then run this: it
    writes each case's rules as files under tests/fixtures/shared/exclusions/<case>/ (JSON, which
    yamldecode reads as YAML) and tests/shared-exclusions.tftest.hcl, one run per case, then
    formats the test file. Run `terraform test` after it.

.EXAMPLE
    ./Update-SharedFixtures.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$shared = Join-Path $PSScriptRoot 'tests/fixtures/shared'
$fixture = 'jsondecode(file("tests/fixtures/shared/detection-exclusions.json"))'
$document = Get-Content -Raw -Path (Join-Path $shared 'detection-exclusions.json') | ConvertFrom-Json -AsHashtable

$folder = Join-Path $shared 'exclusions'
if (Test-Path $folder) { Remove-Item -Recurse -Force $folder }

$runs = for ($number = 0; $number -lt $document.cases.Count; $number++) {
    $case = $document.cases[$number]
    $equal = for ($index = 0; $index -lt $case.rules.Count; $index++) {
        $rule = $case.rules[$index]
        $path = Join-Path -Path $folder -ChildPath $case.name -AdditionalChildPath $rule.file
        New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null
        Set-Content -Path $path -Value ($rule.rule | ConvertTo-Json -Depth 32) -Encoding utf8NoBOM
        "jsonencode(yamldecode(file(`"`${var.custom_detections_dir}/$($rule.file)`"))) == jsonencode($fixture.cases[$number].rules[$index].rule)"
    }

    # A check that fails is an error in a test: a case with an exclusion past or within 30 days
    # of its date expects the check that warns of it.
    $today = [datetime]::ParseExact($case.today, 'yyyy-MM-dd', $null)
    $lapsing = @($case.exclusions | Where-Object {
            ([datetime]::ParseExact($_.expires, 'yyyy-MM-dd', $null) - $today).TotalDays -le 30
        }).Count -gt 0
    $expected = if ($lapsing) { "`n  expect_failures = [check.exclusions_in_force]`n" } else { '' }

    @"
run "$($case.name.Replace('-', '_'))" {
  command = plan
$expected
  variables {
    custom_detections_dir = "tests/fixtures/shared/exclusions/$($case.name)"
    exclusions            = $fixture.cases[$number].exclusions
    as_of                 = $fixture.cases[$number].today
  }

  assert {
    condition     = jsonencode({ for k, r in msgraph_resource.detection_rules : k => r.body.queryCondition.queryText }) == jsonencode($fixture.cases[$number].queries)
    error_message = "Each rule should deploy the query the shared case $($case.name) gives."
  }

  assert {
    condition     = $($equal -join ' && ')
    error_message = "The rule files written for the shared case $($case.name) should hold its rules: rewrite them with just shared-fixtures."
  }
}


"@
}

$header = @'
# The shared exclusion cases: tests/fixtures/shared/detection-exclusions.json is copied from
# libre-devops-helpers (ldo), whose `ldo xdr detections test --exclusions` runs the same line on a
# rule's test cases, and each case's rules are written out as files under shared/exclusions/ (JSON,
# which yamldecode reads as YAML). Each run plans one case on the day it gives and checks every
# rule deploys the query the case expects, so the two projects apply exclusions alike. Generated:
# do not edit by hand; rewrite with `just shared-fixtures` after copying a new version of the file.

mock_provider "msgraph" {}

variables {
  baseline_enabled        = false
  remote_query_validation = false
}


'@

$tests = Join-Path $PSScriptRoot 'tests/shared-exclusions.tftest.hcl'
Set-Content -Path $tests -Value ($header + ($runs -join '').TrimEnd() + "`n") -Encoding utf8NoBOM -NoNewline
terraform fmt $tests | Out-Null
Write-Host "Wrote $($document.cases.Count) shared exclusion case(s) to $tests."
