# Hearth Mail on Kubernetes

The chart in `hearth-mail/` runs one Hearth Mail server with Unbound as its
DNS resolver (a sidecar). PostgreSQL is yours: any
PostgreSQL 14 or later the cluster can reach.

## Install

    kubectl create namespace mail
    kubectl -n mail create secret generic hearth-mail-pg --from-literal=password='<database password>'
    # The channel to Hearth: the same key as Hearth's MAIL_SERVICE_KEY_FILE
    kubectl -n mail create secret generic hearth-mail-hearth --from-file=hearth-key=<the key file>

    helm install mail deploy/helm/hearth-mail -n mail \
      --set image.repository=<registry>/hearth-mail,image.tag=<commit> \
      --set hostname=mail.example.org,publicUrl=https://mail.example.org \
      --set postgres.host=postgres.db.svc.cluster.local,postgres.passwordSecret.name=hearth-mail-pg \
      --set hearth.url=http://hearth.hearth.svc:8081,hearth.keySecret.name=hearth-mail-hearth

The channel to Hearth is required: Hearth signs every mailbox in. To set
up a new store, install first in recovery mode (`recovery.enabled=true`
with a Secret holding `admin:<password>`, `recovery.adminSecret.name`) and,
through the management API as the recovery administrator, create the
domain, an administrator and an API key for it (`x:ApiKey/set` with the
administrator's `accountId`). Give that key to Hearth as its provisioning
key, then upgrade with `recovery.enabled=false` and delete the recovery
Secret.

- Mail ports: Service `<release>-hearth-mail-mail`, a LoadBalancer by
  default with `externalTrafficPolicy: Local` (the server must see
  senders' real addresses).
- JMAP and the management API: Service `<release>-hearth-mail-http`, port
  8080, for your ingress at `publicUrl`.
- One replica (below).

There is no admin console: the server is administered from Hearth's
Administration, through the management API with an API key.

Calendars, contacts and tasks on phones come from Hearth through
ActiveSync's DAV bridge: set `dav.url` to Hearth's DAV root. The bridge
signs in with the phone's own password, Hearth sends meeting mail, nothing
is made in Hearth, and with `dav.privateNetwork` only private addresses are
reached. `activesync: "off"` turns ActiveSync off
(`HEARTH_MAIL_ACTIVESYNC`).

`values.yaml` lists every setting.

## One replica

The chart runs one server pod, with the `Recreate` strategy: at an upgrade
the old pod stops before the new one starts, so clients reconnect and
senders retry for the few seconds in between. It is one replica by design:

- Nothing of the server's state is on the pod's disk. With PostgreSQL for
  everything, the queue, certificates, DKIM keys, Sieve scripts and task
  locks are in the database, so the pod can move to another node freely.
  The 1Gi claim on /var/lib/hearth-mail is the server's working folder
  only.
- Two servers need a cluster coordinator (NATS, Redis, Kafka or Zenoh) so
  they share work and notifications. The chart sets none up and our tests
  do not cover one. Blobs in PostgreSQL are already shared, so storage is
  not what is missing.
- Mail itself limits what more pods would give: inbound needs senders'
  real addresses (the LoadBalancer keeps them with
  `externalTrafficPolicy: Local`), outbound needs a stable address with
  reverse DNS and a good reputation (pin the pod's egress address if your
  cluster changes it with the node), and the Unbound sidecar must reach the
  root servers.

No PodDisruptionBudget is set: with one replica it could only block node
drains. The store's layout upgrade runs at the server's start (stop,
upgrade, serve); with one replica and `Recreate` there is no old pod to
stay compatible with, so there is no separate upgrade Job.

## Stores

PostgreSQL holds everything: the data, the search index, the message
bodies (blobs) and the short-lived keys. The chart's config.json names
only the PostgreSQL data store, and the other stores default to it; keep
it so. That is the configuration Hearth Mail is built and tested on, and
one database is the whole server to back up and restore. Other stores
(blobs on S3, search in another engine, keys in Redis) are not tested;
the repository's README lists them.

## Stopping

`terminationGracePeriodSeconds` is 30. On SIGTERM the server hands back
its task locks (a PostgreSQL delete each), stops its listeners and waits
one second, and up to 25 for messages it is just handing over to another
mail server, so that they aren't sent again at the next start. A stop
usually takes a second or two; the rest is room for a slow database. Nothing is lost if the pod is killed at the end: a message is
acknowledged only once stored, and a lock not handed back expires. There
is no preStop hook: with one replica no other pod takes the traffic, so a
wait before SIGTERM would only accept sessions to drop them.

## Metrics

Off by default. With `metrics.enabled=true` the server serves Prometheus
metrics at `/metrics/prometheus` on its HTTP port, behind a user name and
password from a Secret, and the chart adds a ClusterIP Service
`<release>-hearth-mail-metrics` with the port `metrics` for scrapers:

    kubectl -n mail create secret generic hearth-mail-scrape \
      --from-literal=username=prometheus \
      --from-literal=password="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
    helm upgrade mail deploy/helm/hearth-mail -n mail --reuse-values \
      --set metrics.enabled=true,metrics.secret.name=hearth-mail-scrape

The chart sets `HEARTH_MAIL_METRICS_PROMETHEUS_USERNAME` (from the Secret) and
`HEARTH_MAIL_METRICS_PROMETHEUS_SECRET_FILE` (the mounted password); these
take precedence over a metrics setting in the store. With the Prometheus
Operator, `metrics.serviceMonitor.enabled=true` adds a ServiceMonitor that
scrapes that Service with the same Secret; `metrics.serviceMonitor.labels`
carries the labels your Prometheus selects ServiceMonitors by. OTLP
metrics need no chart value: the standard `OTEL_EXPORTER_OTLP_*`
variables turn them on (the repository's README).

## NetworkPolicy

Off by default: it needs a network plugin that enforces policies, and a
wrong database peer would cut the server off from its store. With
`networkPolicy.enabled=true`:

- The server takes the mail ports (25, 465, 587, 143, 993, 995, 4190,
  443) from anywhere, and port 8080 (JMAP, the API, the pages, the
  metrics) from `networkPolicy.httpFrom` (your ingress controller and
  Prometheus; empty means anyone).
- The server reaches DNS on 53, UDP and TCP, anywhere (Unbound asks the
  root and every authoritative server itself, and the cluster DNS for
  in-cluster names), SMTP on 25, 465 and 587 anywhere, HTTPS on 443
  anywhere (ACME, DNS provider APIs, MTA-STS policies), and PostgreSQL on
  `postgres.port` at `networkPolicy.postgres` (required, NetworkPolicy
  peers; policies see the database pod's own port).
- `networkPolicy.extraEgress` adds egress rules: a Hearth in the cluster
  on plain http (the channel to Hearth's internal listener, `hearth.url`,
  and the DAV bridge) or an OTLP collector.

## DNS

The pod has one resolver, the Unbound sidecar on 127.0.0.1:53
(`dnsPolicy: None`). It resolves from the root and validates DNSSEC, so
DANE stays on and DNS blocklists answer (deploy/compose/README.md, "Why
Unbound", has the reasons). Names under the cluster domain
(`cluster.local` by default) are forwarded to the cluster DNS, so in-cluster
hosts such as the database still resolve; give them their full name
(`postgres.db.svc.cluster.local`): a name with a dot is first asked as
it is, so a short one costs a needless lookup each time.

The cluster DNS address is read from the `kube-system/kube-dns` Service at
install; set `unbound.clusterDnsIp` where that Service has another name.
An init container seeds Unbound's root key (the two root KSKs IANA
publishes) into an emptyDir; Unbound keeps it current from there.

The pod sets the namespaced sysctl `net.ipv4.ip_unprivileged_port_start=0`
so the server binds ports 25 to 995 and Unbound port 53 without root or
capabilities. Every container runs as non-root with a read-only root file
system and no capabilities.

## Tested

    tools/hearth/test-helm-render.sh

Without a cluster, on every CI run: lints the chart, renders it with the
required values and with every optional part on, validates both renders
against the Kubernetes 1.37 schemas (and the ServiceMonitor against its
CRD's), checks the grace period, the metrics Service and ServiceMonitor
and the NetworkPolicies' ports, and that missing values are refused.

    HM_IMAGE=hearth-mail:<commit> tools/hearth/test-helm.sh

After those render checks, on a throwaway kind cluster it installs the
chart with a test PostgreSQL, and checks: the server gets ready; Unbound sets the AD flag on
a signed name and refuses a broken one (dnssec-failed.org); the pod's only
resolver is the sidecar; no DNSSEC warning in the server's log; the
database's in-cluster name resolves; the recovery administrator signs in;
the delivery test to posteo.de finds TLSA records and verifies DANE. It
removes the cluster and its tools afterwards.
