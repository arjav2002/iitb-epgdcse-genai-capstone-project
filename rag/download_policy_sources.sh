#!/usr/bin/env bash
# Download the official policy / guideline documents and the vendor lifecycle & upgrade pages
# for the policy RAG. Every link is the publisher's own (government, standards body or vendor).
#
# Usage:   bash download_policy_sources.sh [target folder]      (default: ./documents)
# Creates: <target>/policy/     guidelines and remediation timelines (part A)
#          <target>/lifecycle/  vendor lifecycle, support dates and upgrade paths (part B)
# Then:    python rag.py ingest <target> --prune
#
# A few sites block command-line downloads (marked "browser" below). If one fails, the script
# says so and continues; open that link in a browser and save the page (HTML or Print -> PDF)
# into the same folder with the file name shown.
#
# Reuse: NIST / CISA / FedRAMP are US government works; NCSC, ASD and OWASP use open licences;
# vendor pages are copyrighted - internal use only, do not redistribute.

set -u
TARGET="${1:-./documents}"
POL="$TARGET/policy"
LIF="$TARGET/lifecycle"
mkdir -p "$POL" "$LIF"

UA='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36'
FAILED=()

get() {   # get <folder> <file name> <url>
  local dir="$1" name="$2" url="$3"
  printf '%-58s ' "$name"
  # Give up fast: 15 s to connect, 60 s per try, abort if slower than 1 KB/s for 15 s,
  # one retry only, 90 s cap overall - so a blocked site never hangs the script.
  if curl -fsSL --connect-timeout 15 --max-time 60 --speed-limit 1024 --speed-time 15 \
          --retry 1 --retry-delay 2 --retry-max-time 90 \
          -A "$UA" -o "$dir/$name.part" "$url" </dev/null; then
    mv "$dir/$name.part" "$dir/$name"
    printf 'ok (%s bytes)\n' "$(wc -c < "$dir/$name" | tr -d ' ')"
  else
    rm -f "$dir/$name.part"
    echo "FAILED - download it in a browser"
    FAILED+=("$dir/$name  <-  $url")
  fi
}

echo "== A. Policies, guidelines and remediation timelines -> $POL"
get "$POL" nist-sp-800-40r4-enterprise-patch-management.pdf   "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-40r4.pdf"
get "$POL" nist-sp-800-53r5-security-controls.pdf             "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf"
get "$POL" nist-sp-800-218-ssdf.pdf                           "https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf"
get "$POL" cisa-bod-22-01-known-exploited-vulnerabilities.html "https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities"
get "$POL" cisa-bod-19-02-internet-accessible-systems.html    "https://www.cisa.gov/news-events/directives/bod-19-02-vulnerability-remediation-requirements-internet-accessible-systems"
get "$POL" cisa-ssvc-guide.pdf                                "https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf"
get "$POL" fedramp-poam-remediation-timelines.html            "https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/"
get "$POL" ncsc-vulnerability-management-guidance.html        "https://www.ncsc.gov.uk/collection/vulnerability-management/guidance"
get "$POL" ncsc-update-by-default-policy.html                 "https://www.ncsc.gov.uk/collection/vulnerability-management/guidance/policy-update-by-default"
get "$POL" asd-patching-applications-and-operating-systems.pdf "https://www.cyber.gov.au/sites/default/files/2025-03/Patching%20applications%20and%20operating%20systems%20%28November%202023%29.pdf"   # browser if blocked
get "$POL" owasp-vulnerability-management-guide.pdf           "https://owasp.org/www-project-vulnerability-management-guide/OWASP-Vuln-Mgm-Guide-Jul23-2020.pdf"

echo
echo "== B. Lifecycle, support timelines and upgrade paths -> $LIF"
get "$LIF" rhel-life-cycle-and-update-policy.html             "https://access.redhat.com/support/policy/updates/errata"
get "$LIF" centos-linux-7-end-of-life.html                    "https://www.redhat.com/en/topics/linux/centos-linux-eol"
get "$LIF" openshift-life-cycle-policy.html                   "https://access.redhat.com/support/policy/updates/openshift"
get "$LIF" kubernetes-version-skew-policy.html                "https://kubernetes.io/releases/version-skew-policy/"
get "$LIF" postgresql-versioning-policy.html                  "https://www.postgresql.org/support/versioning/"                       # browser if blocked
get "$LIF" postgresql-upgrading.html                          "https://www.postgresql.org/docs/current/upgrading.html"
get "$LIF" mysql-8.4-upgrade-paths.html                       "https://dev.mysql.com/doc/refman/8.4/en/upgrade-paths.html"           # browser (blocks curl)
get "$LIF" mongodb-lifecycle-schedule.html                    "https://www.mongodb.com/legal/support-policy/lifecycles"
get "$LIF" mongodb-8.0-upgrade-replica-set.html               "https://www.mongodb.com/docs/manual/release-notes/8.0-upgrade-replica-set/"
get "$LIF" sql-server-2019-lifecycle.html                     "https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2019"
get "$LIF" sql-server-2022-lifecycle.html                     "https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2022"
get "$LIF" clickhouse-update.html                             "https://clickhouse.com/docs/operations/update"
get "$LIF" jenkins-lts-upgrade-guide.html                     "https://www.jenkins.io/doc/upgrade-guide/"
get "$LIF" jenkins-lts-release-line.html                      "https://www.jenkins.io/download/lts/"
get "$LIF" tomcat-which-version.html                          "https://tomcat.apache.org/whichversion.html"
get "$LIF" tomcat-migration-guides.html                       "https://tomcat.apache.org/migration.html"
get "$LIF" kafka-documentation-upgrading.html                 "https://kafka.apache.org/documentation/"
get "$LIF" keycloak-upgrading.html                            "https://www.keycloak.org/docs/latest/upgrading/"
get "$LIF" grafana-upgrade-guide.html                         "https://grafana.com/docs/grafana/latest/upgrade-guide/"
get "$LIF" rabbitmq-upgrade.html                              "https://www.rabbitmq.com/docs/upgrade"
get "$LIF" elastic-stack-upgrade.html                         "https://www.elastic.co/docs/deploy-manage/upgrade"
get "$LIF" redis-upgrade.html                                 "https://redis.io/docs/latest/operate/oss_and_stack/install/upgrade/"
get "$LIF" nginx-versions.html                                "https://nginx.org/en/download.html"

echo
if [ ${#FAILED[@]} -eq 0 ]; then
  echo "All 34 documents downloaded."
else
  echo "${#FAILED[@]} could not be downloaded from the command line. Open each in a browser and save it as:"
  for f in "${FAILED[@]}"; do echo "  $f"; done
fi
echo
echo "Next: python rag.py ingest \"$TARGET\" --prune"
