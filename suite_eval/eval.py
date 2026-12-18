#!/usr/bin/env bash
# ============================================================================
# CVE Intelligence Engine — evaluation cases (30)
# ----------------------------------------------------------------------------
# Each case runs ONE request through scripts/start.py and writes a full
# transcript report to:   artifacts/transcripts/eval/eval-NN.txt
# (and runs/eval-NN.jsonl checkpoint log).
#
# CVE selection:
#   * Realistic mix — ~2/3 target technologies IN your CMDB (should detect
#     impact), ~1/3 are real CVEs for tech you do NOT run (should return
#     "not impacted").
#   * Real CVEs are ones confidently published <= 2026-11-10; cases 01-04 use
#     the CVEs already planted in your DB (Log4Shell + the 2026 PHP/Laravel set)
#     so they always resolve.
#   * Inventory tech vocabulary (from product_onboarding BUILTIN_CPE):
#     postgresql mysql mariadb mongodb redis nginx apache-httpd mssql
#     elasticsearch kafka tomcat keycloak₹rabbitmq grafana jenkins prometheus
#     starrocks java/openjdk php python node.js openssl openssh + log4j + laravel.
#
# NOTE: every case is SINGLE-CVE on purpose. Multi-CVE requests currently hit
#       the known Result.answer 4000-char hang (see logs/RCA_files_to_modify.md),
#       so they are left out until that fix lands — otherwise the batch stalls.
#
# Usage:   bash scripts/eval_cases.sh            # run all 30
#          bash scripts/eval_cases.sh 05 12 20   # run only those case numbers
#          CONF=free bash scripts/eval_cases.sh  # override the config
# ============================================================================
set -u
cd "$(dirname "$0")/.." || exit 1          # repo root (CLP)
CONF="${CONF:-cve}"                         # paid OpenRouter config by default
OUTDIR="artifacts/transcripts/eval"
mkdir -p "$OUTDIR"

ONLY=" $* "                                 # if args given, run only those ids

run() {   # run <id> <question>
  local id="$1" q="$2"
  if [ "$#" -ge 1 ] && [ -n "${1:-}" ] && [ "$ONLY" != "  " ]; then
    case "$ONLY" in *" $id "*) ;; *) return 0 ;; esac
  fi
  echo "======================================================================"
  echo "[eval-$id] $q"
  echo "----------------------------------------------------------------------"
  uv run python scripts/start.py --config "$CONF" \
      --thread "eval-$id" --out "$OUTDIR/eval-$id.txt" "$q" \
    || echo "  [eval-$id FAILED — continuing]"
  echo
}

# ---------------------------------------------------------------------------
# IMPACTED set — CVEs on technologies in the CMDB (should detect exposure)
# ---------------------------------------------------------------------------
run 01 "Assess CVE-2021-44228 (Log4Shell) and check if our infra is impacted or not."                                   # log4j   [in DB]
run 02 "Assess CVE-2026-109618 and check if our infra is impacted or not."                                              # php-fpm [in DB]
run 03 "Are we exposed to CVE-2026-109619? List the affected assets, products and their owners."                        # php-fpm [in DB]
run 04 "Impact assessment for CVE-2026-114509 (laravel/framework): which assets are affected and what is the fix?"      # laravel [in DB]
run 05 "Is CVE-2024-4577 (PHP-CGI argument injection) exploitable in our environment? Give a remediation plan."         # php
run 06 "Assess CVE-2025-24813 (Apache Tomcat RCE): severity, KEV/EPSS status, and our exposure."                        # tomcat
run 07 "Which of our CIs run software affected by CVE-2024-50379 (Apache Tomcat)? What is the priority?"                 # tomcat
run 08 "Do we need to act on CVE-2023-25194 (Apache Kafka Connect JNDI)? If yes, what is the SLA due date?"             # kafka
run 09 "Assess CVE-2024-8698 (Keycloak SAML signature bypass) and check if our infra is impacted or not."               # keycloak
run 10 "Are we vulnerable to CVE-2024-6387 (OpenSSH regreSSHion)? Which hosts, and how urgent is remediation?"          # openssh
run 11 "Impact and remediation for CVE-2025-1094 (PostgreSQL psql SQL injection) across our estate."                    # postgresql
run 12 "Assess CVE-2024-31449 (Redis Lua RCE): are any of our cache tiers affected and already patched?"               # redis
run 13 "Is CVE-2024-23897 (Jenkins arbitrary file read) a risk to us? Give severity, exposure and owners."              # jenkins
run 14 "Assess CVE-2024-9264 (Grafana SQL expressions RCE) and recommend a decision for our assets."                    # grafana
run 15 "Are we exposed to CVE-2022-3786 (OpenSSL X.509 punycode overflow)? Which assets and what is the fixed version?" # openssl
run 16 "Do we run anything affected by CVE-2023-46118 (RabbitMQ DoS)? Assess impact and priority."                      # rabbitmq
run 17 "Assess CVE-2022-22965 (Spring4Shell) for our Java/Tomcat assets and check if our infra is impacted or not."     # spring/java
run 18 "Impact assessment for CVE-2021-44832 (Log4j RCE via JDBC Appender): are our log4j hosts affected?"             # log4j
run 19 "Is CVE-2023-31419 (Elasticsearch DoS) relevant to us? List affected CIs and the remediation window."            # elasticsearch
run 20 "Assess CVE-2024-52301 (Laravel environment manipulation): our exposure, priority and fixed version."           # laravel

# ---------------------------------------------------------------------------
# NOT-IMPACTED set — real CVEs for tech NOT in the CMDB (should return clean)
# ---------------------------------------------------------------------------
run 21 "Assess CVE-2024-21762 (Fortinet FortiOS SSL-VPN RCE) and check if our infra is impacted or not."                # fortinet  (not in CMDB)
run 22 "Are we exposed to CVE-2023-4966 (Citrix NetScaler 'CitrixBleed')? Which assets, if any?"                        # citrix    (not in CMDB)
run 23 "Do we need to act on CVE-2023-34362 (MOVEit Transfer SQL injection)?"                                           # moveit    (not in CMDB)
run 24 "Assess CVE-2023-20198 (Cisco IOS XE web UI privilege escalation) for our estate."                               # cisco     (not in CMDB)
run 25 "Is CVE-2021-21974 (VMware ESXi OpenSLP RCE) a risk to our infrastructure?"                                      # vmware    (not in CMDB)
run 26 "Assess CVE-2023-7028 (GitLab account takeover) and tell me if we are impacted."                                 # gitlab    (not in CMDB)
run 27 "Are we exposed to CVE-2023-22515 (Atlassian Confluence broken access control)?"                                 # confluence(not in CMDB)
run 28 "Assess CVE-2024-3400 (Palo Alto PAN-OS GlobalProtect command injection) for our assets."                        # paloalto  (not in CMDB)
run 29 "Do any of our CIs run software affected by CVE-2022-1388 (F5 BIG-IP iControl REST)?"                           # f5        (not in CMDB)
run 30 "Assess CVE-2020-0796 (Windows SMBv3 'SMBGhost') and check if our infra is impacted or not."                     # windows   (not in CMDB)

# --- SIMPLE / smoke cases (should all pass) ---------------------------------
run s01 "What is the CVSS base score and severity of CVE-2021-44228?"
run s02 "Is CVE-2021-44228 listed in the CISA KEV catalog?"
run s03 "What is the EPSS score of CVE-2026-109618?"
run s04 "Are there any public exploits known for CVE-2021-44228?"
run s05 "What are the fixed versions for CVE-2026-109618?"
run s06 "Give me a one-paragraph summary of CVE-2026-109619."
run s07 "What CWE weakness is associated with CVE-2021-44228?"
run s08 "What is the attack vector of CVE-2021-44228?"
run s09 "List all products in our inventory."
run s10 "Show the details of the asset prd-use1-web-php-01."
run s11 "What software is installed on prd-use1-web-php-legacy-01?"
run s12 "Which of our assets run php-fpm?"
run s13 "Which of our assets are internet-facing?"
run s14 "When was our CVE data last refreshed?"
run s15 "What is the risk score for CVE-2026-109618 on our assets?"
run s16 "What is the remediation SLA due date for CVE-2026-109618?"
run s17 "What is the end-of-life status of PHP 7.4.33?"
run s18 "What advisories exist for CVE-2026-114509?"
run s19 "What does our policy say is the remediation deadline for a P1 vulnerability?"
run s20 "Is the asset prd-use1-web-php-02 affected by CVE-2026-109618, given it runs PHP 8.3.36?"
echo "======================================================================"
echo "Done. Reports: $OUTDIR/eval-NN.txt   (checkpoints: runs/eval-NN.jsonl)"
echo "Expected: cases 01-20 should mostly DETECT exposure; 21-30 should come"
echo "back NOT impacted. Grep each report's end state for the verdict."
echo "======================================================================"