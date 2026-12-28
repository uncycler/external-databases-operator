# Preparing an OpenSearch cluster

The operator uses the REST API of the security plugin, which is part of the standard
distribution. Elasticsearch has another API and is not supported.

Tested versions: OpenSearch 2.19 and 3.

## Cluster configuration

Every node needs these lines in `opensearch.yml`, and a restart:

```yaml
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: certs/server.crt
plugins.security.ssl.http.pemkey_filepath: certs/server.key
plugins.security.ssl.http.pemtrustedcas_filepath: certs/client-ca.crt
plugins.security.ssl.http.clientauth_mode: OPTIONAL
plugins.security.restapi.roles_enabled: [all_access, external_databases_operator]
```

- `roles_enabled` lists the roles that may manage users. If you already have this line, only
  add `external_databases_operator`.
- With `OPTIONAL`, which is the default, a client may show a certificate or use a password.
- OpenSearch only reads private keys in the format PKCS #8, which start with
  `BEGIN PRIVATE KEY`.

The server's certificate must be valid for the host name in the resource. If a private CA
signed it, reference that CA in `spec.tls.caRef`.

## Admin account

Create the role, the mapping and the user, for example with an administrator's account in the
Dev Tools of OpenSearch Dashboards:

```
PUT _plugins/_security/api/roles/external_databases_operator
{"cluster_permissions": ["cluster:monitor/main"]}

PUT _plugins/_security/api/rolesmapping/external_databases_operator
{"users": ["external_databases_operator"]}

PUT _plugins/_security/api/internalusers/external_databases_operator
{"password": "..."}
```

The role itself gives no access to documents. But **this account can give itself any
permission**, because it manages users and roles. Protect its Secret accordingly.

Store the password under the key `password` in a Secret, in the namespace of the
`DatabaseServer`, or in the operator's namespace for a `ClusterDatabaseServer`. To use a
client certificate instead, skip the internal user, and store `tls.crt` and `tls.key` for a
certificate with this name as its CN.

## Declaring the cluster

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: search
spec:
  engine: OpenSearch
  endpoints:
    - host: search.example.com
      port: 9200
  tls:
    caRef: {kind: ConfigMap, name: search-ca}
  admin:
    username: external_databases_operator
    authMethod: Password
    secretRef: {name: search-admin}
  authMethods: [MTLS, Password]
```

OpenSearch copies users to all nodes, so there is one endpoint: a node, or the address of a
load balancer. For client certificates, the load balancer must pass TLS through to the nodes.

## Client certificates for users

Users authenticate with certificates when `MTLS` is in the cluster's `authMethods`.

1. Fetch the CA certificate of the operator, and add it to the file in
   `pemtrustedcas_filepath`:

   ```sh
   kubectl get configmap external-databases-operator-client-ca \
     -n external-databases-operator-system -o jsonpath='{.data.ca\.crt}' > client-ca.crt
   ```

2. Let the cluster take the user name from the certificate. Add this to `authc` in the security
   plugin's `config.yml`, with an `order` lower than that of the other methods, and apply it
   with `securityadmin.sh`:

   ```yaml
   certificate:
     http_enabled: true
     order: 0
     http_authenticator:
       type: clientcert
       config: {username_attribute: cn}
       challenge: false
     authentication_backend: {type: noop}
   ```

> **Check `plugins.security.authcz.admin_dn` first.** A certificate with one of these names has
> full control of the cluster. The operator's certificates only have a CN, so an entry such as
> `CN=admin` would match a user named `admin`. Use names with more parts, such as
> `CN=admin,O=Example`.

Anyone with a certificate from a CA in this file can log in under the name it contains.

A user with a certificate has no internal user, so it does not appear in that list. It exists as
a role and a mapping with its name.

## Permissions

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
spec:
  serverRef:
    name: search
  opensearch:
    indices:
      - patterns: ["shop-*"]
        access: ReadWrite
      - patterns: ["catalog"]
        actions: ["indices:data/read/search*"]
    clusterPermissions: ["cluster:monitor/health"]
```

| Access | Allows |
|---|---|
| `ReadOnly` | Reading and searching documents, and reading the settings of the index |
| `ReadWrite` | The same, plus adding, changing and deleting documents. Writing to a missing index does not create it |
| `Owner` | Everything on these indices, including creating and deleting them |

- `actions` adds permissions or action groups of OpenSearch to a preset, or replaces it.
- `clusterPermissions` applies to the whole cluster. Permissions to manage users are refused.
- Every user can read the version of the cluster. Those with access to indices can also send
  requests that cover several documents, such as `_bulk` and `_msearch`. OpenSearch still checks
  each index.
- The operator does not manage tenants of OpenSearch Dashboards, or permissions on single
  documents or fields.

**The permissions are exactly those of the resource.** The operator reverts manual changes to
the role, the mapping and the internal user. If someone maps the user to another role, the
operator does not change that role, because others may use it. The status names it. There are no
`Database` resources for OpenSearch, and `spec.grants` does not apply.

The ID of the resource is stored in the description of the role. **Do not remove it**: it is how
the operator recognises its own users.

## Using the credentials

`uri` is the address of the cluster, without the username and password:

```sh
curl "$(cat /credentials/uri)/shop-orders/_search" --cacert /credentials/ca.crt \
  --cert /credentials/tls.crt --key /credentials/tls.key
```

With a password, replace the last line by
`-u "$(cat /credentials/username):$(cat /credentials/password)"`.

## Changing the password

```sh
kubectl annotate databaseuser <name> --overwrite \
  external-databases.mautadine.com/rotate-password="$(date +%s)"
```

`spec.passwordRotation.interval` does it on a schedule. OpenSearch accepts one password per
user, so **requests fail until the pod reads the new one**. Certificates do not have this
problem.

If a certificate leaked, set another `spec.username`.

## Deleting a user

Deleting the resource removes the role, the mapping and the internal user. **The indices stay.**

A certificate is valid until it expires, even if its user is deleted. It then has no
permissions, except those you gave to everyone, for example with a mapping to `*`.

| `Ready` reason of a cluster | Meaning |
|---|---|
| `Available` | The cluster can be managed |
| `UnsupportedServer` | It is not OpenSearch, is too old, or the security plugin is off |
| `InsufficientPrivileges` | The operator's account may not use the APIs in the message |
| `ConnectionFailed` | The cluster is unreachable, or its certificate could not be verified |
| `AuthenticationFailed` | The cluster refused the credentials, or ignored the certificate |

The [PostgreSQL guide](postgresql.md#checking-the-result) lists the reasons that are the same
for all engines.
