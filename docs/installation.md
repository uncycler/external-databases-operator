# Installation

You need Kubernetes 1.30 or later, and permission to create CRDs and cluster
roles.

## Helm

```sh
helm install external-databases-operator \
  oci://registry-1.docker.io/uncycler/external-databases-operator --version 0.0.3 \
  --namespace external-databases-operator-system --create-namespace
```

[values.yaml](../charts/external-databases-operator/values.yaml) describes every
setting. Install the operator once per cluster.

## Plain manifests

Each [release](https://github.com/uncycler/external-databases-operator/releases)
has an `install.yaml`, rendered from the chart with its default settings:

```sh
kubectl apply --server-side -f \
  https://github.com/uncycler/external-databases-operator/releases/download/v0.0.3/install.yaml
```

## Limit access to Secrets

By default the operator can read and write Secrets in every namespace, because it
does not know in advance where servers and users will be declared. To limit it,
list the namespaces that hold a `DatabaseServer` or `DatabaseUser`:

```yaml
secretAccess:
  clusterWide: false
  namespaces: [team-a, team-b]
```

The namespaces must exist before you install the chart. The operator's own
namespace, which holds the Secrets of cluster-wide servers, is always included.
Resources in any other namespace report the reason `AccessDenied`.

## Back up the client CA

The operator creates a CA the first time it starts, and database servers have to
trust it before users can log in with a certificate. The private key is in the
Secret `external-databases-operator-client-ca`, in the operator's namespace.

Back this Secret up. If it is lost, the operator stops issuing certificates
instead of creating another CA, because no server would trust it.

To use your own CA, create the Secret before you install the operator, with the
keys `tls.crt` and `tls.key`.

## Check signatures

Images and charts are signed with [cosign](https://docs.sigstore.dev/) by the
release workflow of this repository, without a long-lived key. Checking them needs
cosign 3 or later:

```sh
cosign verify docker.io/uncycler/external-databases-operator:v0.0.3 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/uncycler/external-databases-operator/.github/workflows/release.yml@refs/tags/v0.0.3
```

The chart is in the same repository as the image, and has the same version. Its tag
has no `v`: use `:0.0.3` in the command above to check the chart.

## Metrics

Metrics are served over HTTPS on port 8443. Prometheus needs permission to get
`/metrics`, which the cluster role ending in `-metrics-reader` gives. With the
Prometheus operator, set `metrics.serviceMonitor.enabled`.

Alert on certificates that were not renewed:
`external_databases_user_certificate_expiry_timestamp_seconds` and
`external_databases_client_ca_expiry_timestamp_seconds`.

## Upgrade and uninstall

`helm upgrade` also updates the CRDs. `helm uninstall` keeps them, together with
your resources. The databases and their users stay on the servers.

To remove everything, delete the resources **while the operator is running**, so
that it can clean up on the servers. Then uninstall the chart and delete the
CRDs.
