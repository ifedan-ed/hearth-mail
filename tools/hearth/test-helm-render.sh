#!/usr/bin/env bash
# Render checks for the Helm chart (deploy/helm/hearth-mail), with no
# cluster: light enough for every CI run, and the first step of
# tools/hearth/test-helm.sh.
#
#   tools/hearth/test-helm-render.sh
#
# It lints the chart, renders it with the required values only and with
# every optional part on, validates both renders against the Kubernetes
# schemas (kubeconform, strict, the ServiceMonitor against its CRD's
# schema), checks what the render must hold (the grace period, the metrics
# Service and ServiceMonitor, the NetworkPolicies' ports, the channel to
# Hearth's settings) and that bad or missing values are refused. HELM and KUBECONFORM name binaries to use;
# without them pinned releases are downloaded and checksum-checked. Needs
# the internet for the schemas.
set -euo pipefail
cd "$(dirname "$0")/../.."

HELM_VERSION=v4.3.2
KUBECONFORM_VERSION=v0.8.0
KUBECONFORM_SHA256=9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883
# The Kubernetes version the schemas are for, and pinned schema sources.
K8S_VERSION=1.37.0
K8S_SCHEMAS=https://raw.githubusercontent.com/yannh/kubernetes-json-schema/e62c03bd5a52fd34ff6ac28d083e2a300e0ae7c1
CRD_SCHEMAS=https://raw.githubusercontent.com/datreeio/CRDs-catalog/a156431e79b70bc42c4a280a90abc1d5f1045e69
CHART=deploy/helm/hearth-mail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }
check() { if eval "$1"; then pass "$2"; else fail "$2"; fi; }

# ------------------------------------------------------------- tools ----
if [ -z "${HELM:-}" ]; then
  curl -fsSLo "$work/helm.tgz" "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz"
  echo "$(curl -fsSL "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz.sha256sum" | awk '{print $1}')  $work/helm.tgz" | sha256sum -c --quiet -
  tar xzf "$work/helm.tgz" -C "$work" --strip-components=1 linux-amd64/helm
  HELM="$work/helm"
fi
if [ -z "${KUBECONFORM:-}" ]; then
  curl -fsSLo "$work/kc.tgz" "https://github.com/yannh/kubeconform/releases/download/$KUBECONFORM_VERSION/kubeconform-linux-amd64.tar.gz"
  echo "$KUBECONFORM_SHA256  $work/kc.tgz" | sha256sum -c --quiet -
  tar xzf "$work/kc.tgz" -C "$work" kubeconform
  KUBECONFORM="$work/kubeconform"
fi

# The values every install must give; the cluster DNS address is set so
# nothing is looked up.
required=(--set image.tag=t,hostname=mail.example.org,publicUrl=https://mail.example.org
  --set postgres.host=postgres.db.svc.cluster.local,postgres.passwordSecret.name=pg
  --set unbound.clusterDnsIp=10.96.0.10)
# Every optional part on (the Hearth console sign-in, the DAV bridge, the
# channel to Hearth, recovery, metrics, the ServiceMonitor, NetworkPolicies).
all_on="$work/all-on.yaml"
cat >"$all_on" <<'EOF'
adminUrl: https://admin.example.org
console:
  signIn: hearth
  hearth: {url: https://hearth.example.org, publicKeySecret: {name: hearth-key}}
dav: {url: http://hearth.hearth.svc.cluster.local:8080/remote.php/dav}
hearth: {url: http://hearth.hearth.svc.cluster.local:8081, keySecret: {name: hearth-key}}
recovery: {enabled: true, adminSecret: {name: recovery}}
metrics:
  enabled: true
  secret: {name: scrape}
  serviceMonitor: {enabled: true, labels: {release: prom}}
networkPolicy:
  enabled: true
  postgres:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: db}}
  httpFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress}}
  adminFrom:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ingress}}
  extraEgress:
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: hearth}}}]
      ports: [{protocol: TCP, port: 8080}, {protocol: TCP, port: 8081}]
EOF

# --------------------------------------------------------- lint, render ----
"$HELM" lint "$CHART" --strict "${required[@]}" >/dev/null
pass "helm lint --strict (required values)"
"$HELM" lint "$CHART" --strict "${required[@]}" -f "$all_on" >/dev/null
pass "helm lint --strict (every optional part on)"
"$HELM" template x "$CHART" "${required[@]}" >"$work/default.yaml"
"$HELM" template x "$CHART" "${required[@]}" -f "$all_on" >"$work/all.yaml"
for render in default all; do
  "$KUBECONFORM" -strict -summary -kubernetes-version "$K8S_VERSION" \
    -schema-location "$K8S_SCHEMAS/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json" \
    -schema-location "$CRD_SCHEMAS/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" \
    "$work/$render.yaml"
  pass "kubeconform: the $render render is valid Kubernetes $K8S_VERSION"
done

# ------------------------------------------------- what the render holds ----
# One document of a render (default or all), by kind and metadata name, as
# YAML text for grep: the checks need no YAML parser that way.
doc() {
  awk -v k="kind: $2" -v n="  name: $3" '
    function flush() { if (kind && name) printf "%s", body; body = ""; kind = name = 0 }
    $0 == "---" { flush(); next }
    { body = body $0 "\n"; if ($0 == k) kind = 1; if ($0 == n) name = 1 }
    END { flush() }' "$work/$1.yaml"
}
check 'doc default Deployment x-hearth-mail | grep -q "^      terminationGracePeriodSeconds: 30$"' \
  "the server's grace period is set (30 s)"
check '! doc default Deployment x-hearth-mail | grep -q "preStop:"' "no preStop hook"
check '! grep -q "kind: ServiceMonitor\|kind: NetworkPolicy\|x-hearth-mail-metrics" "$work/default.yaml"' \
  "metrics, ServiceMonitor and NetworkPolicies are off by default"
check 'doc all Service x-hearth-mail-metrics | grep -q "name: metrics, port: 8080, targetPort: http"' \
  "metrics on: a Service with the port metrics"
check 'doc all Deployment x-hearth-mail | grep -q "INBUXA_METRICS_PROMETHEUS_SECRET_FILE, value: /run/secrets/metrics/password"' \
  "metrics on: the server reads the scrape password from the mounted Secret"
sm=$(doc all ServiceMonitor x-hearth-mail)
check 'grep -q "path: /metrics/prometheus" <<<"$sm" && grep -q "release: prom" <<<"$sm" && grep -q "app.kubernetes.io/component: metrics" <<<"$sm"' \
  "the ServiceMonitor scrapes /metrics/prometheus on the metrics Service, with the given labels"
np=$(doc all NetworkPolicy x-hearth-mail)
check '(for p in 25 465 587 143 993 995 4190 443 8080; do grep -q "port: $p}" <<<"$np" || exit 1; done)' \
  "the server's policy lets in the mail ports and 8080"
check 'grep -q "protocol: UDP, port: 53" <<<"$np" && grep -q "protocol: TCP, port: 53" <<<"$np" && grep -q "port: 5432}" <<<"$np" && grep -q "kubernetes.io/metadata.name: hearth" <<<"$np"' \
  "the server's policy lets out DNS on UDP and TCP, PostgreSQL and the extra rule"
check 'doc all Deployment x-hearth-mail | grep -q "INBUXA_HEARTH_URL, value: \"http://hearth.hearth.svc.cluster.local:8081\"" && doc all Deployment x-hearth-mail | grep -q "INBUXA_HEARTH_KEY_FILE, value: /run/secrets/hearth/hearth-key" && doc all Deployment x-hearth-mail | grep -q "secretName: hearth-key"' \
  "the channel to Hearth on: its URL and key file set, the key mounted"
check '! grep -q "INBUXA_HEARTH\|CONTACTS_LOOKUP" "$work/default.yaml"' "the channel to Hearth off: neither setting"
check 'doc all NetworkPolicy x-hearth-mail-admin | grep -q "policyTypes: \[Ingress\]"' \
  "the admin console's policy limits ingress only"

# ------------------------------------------------------------ refusals ----
refused() { ! "$HELM" template x "$CHART" "$@" >/dev/null 2>&1; }
check 'refused --set unbound.clusterDnsIp=10.96.0.10' "the required values missing: refused"
check 'refused "${required[@]}" --set hearth.url=http://hearth:8081 && refused "${required[@]}" --set hearth.keySecret.name=hearth-key' \
  "one of hearth.url and hearth.keySecret.name: refused"
check 'refused "${required[@]}" --set metrics.enabled=true' "metrics without a Secret: refused"
check 'refused "${required[@]}" --set metrics.serviceMonitor.enabled=true' "a ServiceMonitor without metrics: refused"
check 'refused "${required[@]}" --set networkPolicy.enabled=true' "NetworkPolicies without the database's peers: refused"

echo
if [ "$fails" = 0 ]; then echo "all render checks passed"; else echo "$fails render check(s) failed"; exit 1; fi
