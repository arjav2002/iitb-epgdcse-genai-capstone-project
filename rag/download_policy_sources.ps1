<#
.SYNOPSIS
  Download the official policy/guideline documents and vendor lifecycle & upgrade pages for the policy RAG.
  PowerShell equivalent of download_policy_sources.sh.

.DESCRIPTION
  Every link is the publisher's own (government, standards body or vendor).

  Usage:   .\download_policy_sources.ps1 [target folder]      (default: .\documents)
  Creates: <target>\policy\     guidelines and remediation timelines (part A)
           <target>\lifecycle\  vendor lifecycle, support dates and upgrade paths (part B)
  Then:    python rag.py ingest <target> --prune

  A few sites block command-line downloads (marked "browser" below in comments). If one fails, the script
  says so and continues; open that link in a browser and save the page (HTML or Print -> PDF)
  into the same folder with the file name shown.

  Reuse: NIST / CISA / FedRAMP are US government works; NCSC, ASD and OWASP use open licences;
  vendor pages are copyrighted - internal use only, do not redistribute.
#>

param(
  [string]$Target = ".\documents"
)

$ErrorActionPreference = "Stop"
$Pol = Join-Path $Target "policy"
$Lif = Join-Path $Target "lifecycle"
New-Item -ItemType Directory -Force -Path $Pol, $Lif | Out-Null

$UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36'
$Failed = New-Object System.Collections.Generic.List[string]
$Curl = Get-Command curl.exe -ErrorAction SilentlyContinue

function Get-Doc {
  param(
    [string]$Dir,
    [string]$Name,
    [string]$Url
  )
  $dest = Join-Path $Dir $Name
  $part = "$dest.part"
  "{0,-58} " -f $Name | Write-Host -NoNewline

  $ok = $false
  try {
    if ($Curl) {
      # Give up fast: 15 s to connect, 60 s per try, abort if slower than 1 KB/s for 15 s,
      # one retry only, 90 s cap overall - so a blocked site never hangs the script.
      & $Curl.Source -fsSL --connect-timeout 15 --max-time 60 --speed-limit 1024 --speed-time 15 `
        --retry 1 --retry-delay 2 --retry-max-time 90 `
        -A $UA -o $part $Url
      if ($LASTEXITCODE -eq 0 -and (Test-Path $part)) { $ok = $true }
    } else {
      $iwrParams = @{
        Uri = $Url
        OutFile = $part
        UserAgent = $UA
        UseBasicParsing = $true
        MaximumRedirection = 10
        TimeoutSec = 90
      }
      Invoke-WebRequest @iwrParams
      if (Test-Path $part) { $ok = $true }
    }
  } catch {
    $ok = $false
  }

  if ($ok) {
    Move-Item -Force $part $dest
    $bytes = (Get-Item $dest).Length
    Write-Host "ok ($bytes bytes)"
  } else {
    Remove-Item -Force $part -ErrorAction SilentlyContinue
    Write-Host "FAILED - download it in a browser"
    $Failed.Add("$dest  <-  $Url")
  }
}

Write-Host "== A. Policies, guidelines and remediation timelines -> $Pol"
Get-Doc $Pol "nist-sp-800-40r4-enterprise-patch-management.pdf"   "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-40r4.pdf"
Get-Doc $Pol "nist-sp-800-53r5-security-controls.pdf"             "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf"
Get-Doc $Pol "nist-sp-800-218-ssdf.pdf"                           "https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf"
Get-Doc $Pol "cisa-bod-22-01-known-exploited-vulnerabilities.html" "https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities"
Get-Doc $Pol "cisa-bod-19-02-internet-accessible-systems.html"    "https://www.cisa.gov/news-events/directives/bod-19-02-vulnerability-remediation-requirements-internet-accessible-systems"
Get-Doc $Pol "cisa-ssvc-guide.pdf"                                "https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf"
Get-Doc $Pol "fedramp-poam-remediation-timelines.html"            "https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/"
Get-Doc $Pol "ncsc-vulnerability-management-guidance.html"        "https://www.ncsc.gov.uk/collection/vulnerability-management/guidance"
Get-Doc $Pol "ncsc-update-by-default-policy.html"                 "https://www.ncsc.gov.uk/collection/vulnerability-management/guidance/policy-update-by-default"
Get-Doc $Pol "asd-patching-applications-and-operating-systems.pdf" "https://www.cyber.gov.au/sites/default/files/2025-03/Patching%20applications%20and%20operating%20systems%20%28November%202023%29.pdf"   # browser if blocked
Get-Doc $Pol "owasp-vulnerability-management-guide.pdf"           "https://owasp.org/www-project-vulnerability-management-guide/OWASP-Vuln-Mgm-Guide-Jul23-2020.pdf"

Write-Host ""
Write-Host "== B. Lifecycle, support timelines and upgrade paths -> $Lif"
Get-Doc $Lif "rhel-life-cycle-and-update-policy.html"             "https://access.redhat.com/support/policy/updates/errata"
Get-Doc $Lif "centos-linux-7-end-of-life.html"                    "https://www.redhat.com/en/topics/linux/centos-linux-eol"
Get-Doc $Lif "openshift-life-cycle-policy.html"                   "https://access.redhat.com/support/policy/updates/openshift"
Get-Doc $Lif "kubernetes-version-skew-policy.html"                "https://kubernetes.io/releases/version-skew-policy/"
Get-Doc $Lif "postgresql-versioning-policy.html"                  "https://www.postgresql.org/support/versioning/"                       # browser if blocked
Get-Doc $Lif "postgresql-upgrading.html"                          "https://www.postgresql.org/docs/current/upgrading.html"
Get-Doc $Lif "mysql-8.4-upgrade-paths.html"                       "https://dev.mysql.com/doc/refman/8.4/en/upgrade-paths.html"           # browser (blocks curl)
Get-Doc $Lif "mongodb-lifecycle-schedule.html"                    "https://www.mongodb.com/legal/support-policy/lifecycles"
Get-Doc $Lif "mongodb-8.0-upgrade-replica-set.html"               "https://www.mongodb.com/docs/manual/release-notes/8.0-upgrade-replica-set/"
Get-Doc $Lif "sql-server-2019-lifecycle.html"                     "https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2019"
Get-Doc $Lif "sql-server-2022-lifecycle.html"                     "https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2022"
Get-Doc $Lif "clickhouse-update.html"                             "https://clickhouse.com/docs/operations/update"
Get-Doc $Lif "jenkins-lts-upgrade-guide.html"                     "https://www.jenkins.io/doc/upgrade-guide/"
Get-Doc $Lif "jenkins-lts-release-line.html"                      "https://www.jenkins.io/download/lts/"
Get-Doc $Lif "tomcat-which-version.html"                          "https://tomcat.apache.org/whichversion.html"
Get-Doc $Lif "tomcat-migration-guides.html"                       "https://tomcat.apache.org/migration.html"
Get-Doc $Lif "kafka-documentation-upgrading.html"                 "https://kafka.apache.org/documentation/"
Get-Doc $Lif "keycloak-upgrading.html"                            "https://www.keycloak.org/docs/latest/upgrading/"
Get-Doc $Lif "grafana-upgrade-guide.html"                         "https://grafana.com/docs/grafana/latest/upgrade-guide/"
Get-Doc $Lif "rabbitmq-upgrade.html"                              "https://www.rabbitmq.com/docs/upgrade"
Get-Doc $Lif "elastic-stack-upgrade.html"                         "https://www.elastic.co/docs/deploy-manage/upgrade"
Get-Doc $Lif "redis-upgrade.html"                                 "https://redis.io/docs/latest/operate/oss_and_stack/install/upgrade/"
Get-Doc $Lif "nginx-versions.html"                                "https://nginx.org/en/download.html"

Write-Host ""
if ($Failed.Count -eq 0) {
  Write-Host "All 34 documents downloaded."
} else {
  Write-Host "$($Failed.Count) could not be downloaded from the command line. Open each in a browser and save it as:"
  foreach ($f in $Failed) { Write-Host "  $f" }
}
Write-Host ""
Write-Host "Next: python rag.py ingest `"$Target`" --prune"
