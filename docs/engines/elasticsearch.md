# Preparing an Elasticsearch cluster

This guide covers `spec.engine: Elasticsearch`: clusters that you run, and Elastic Cloud Hosted.
Elastic Cloud Serverless is not supported. For OpenSearch, see [its own guide](opensearch.md).

Tested versions: 8.19 and 9.6. Versions before 8.19 are refused.

**Elasticsearch only accepts client certificates with a Platinum or Enterprise licence, or a trial.**
With the free Basic licence, use `authMethods: [Password]`. If you list `MTLS` anyway, the server
resource says that the licence does not allow it. The operator never falls back to a password on its own.

## Cluster configuration

Every node needs these lines in `elasticsearch.yml`, and a restart:

```yaml
xpack.security.enabled: true
xpack.security.http.ssl.enabled: true
xpack.security.http.ssl.certificate: certs/server.crt
xpack.security.http.ssl.key: certs/server.key
```

The server's certificate must be valid for the host name in the resource. If a private CA
signed it, reference that CA in `spec.tls.caRef`.

## Admin account

Create a role and a user, for example with an administrator's account in the Dev Tools of Kibana:

```
PUT _security/role/external_databases_operator
{"cluster": ["manage_security", "monitor"]}

PUT _security/user/external_databases_operator
{"password": "...", "roles": ["external_databases_operator"]}
```

The role itself gives no access to documents. But **this account can give itself any
permission**, because it manages users and roles. Protect its Secret accordingly.

Store the password under the key `password` in a Secret, in the namespace of the
`DatabaseServer`, or in the operator's namespace for a `ClusterDatabaseServer`.

## Declaring the cluster

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: search
spec:
  engine: Elasticsearch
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

Elasticsearch copies users to all nodes, so there is one endpoint: a node, or the address of a
load balancer. For client certificates, the load balancer must pass TLS through to the nodes.

## Client certificates for users

Users authenticate with certificates when `MTLS` is in the cluster's `authMethods`.

1. Fetch the CA certificate of the operator, and copy it to every node:

   ```sh
   kubectl get configmap external-databases-operator-client-ca \
     -n external-databases-operator-system -o jsonpath='{.data.ca\.crt}' > client-ca.crt
   ```

2. Add a PKI realm to `elasticsearch.yml` on every node, and restart it:

   ```yaml
   xpack.security.http.ssl.client_authentication: optional
   xpack.security.http.ssl.certificate_authorities: [certs/client-ca.crt]
   xpack.security.authc.realms.pki.external_databases.order: 10
   xpack.security.authc.realms.pki.external_databases.certificate_authorities: [certs/client-ca.crt]
   ```

- If you already set `http.ssl.certificate_authorities`, add the file to the list.
- The name of the realm is up to you. The operator finds it.
- `order` must differ from that of your other realms.
- Leave `username_pattern` out. The name of the user is then the CN of the certificate, which the operator
  relies on.

**If you have other PKI realms, check which CAs they trust.** A certificate from any of them, with the name of
a user of the operator, logs in as that user.

A user with a certificate is a role and a role mapping. It does not appear in the list of users.

## Permissions

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
spec:
  serverRef:
    name: search
  elasticsearch:
    indices:
      - patterns: ["shop-*"]
        access: ReadWrite
      - patterns: ["logs-shop"]
        privileges: [create_doc, auto_configure]
    clusterPrivileges: [monitor]
```

| Access | Privileges on the indices |
|---|---|
| `ReadOnly` | `read`, `view_index_metadata` |
| `ReadWrite` | Also `write`. Writing to a missing index does not create it |
| `Owner` | `all`, which includes creating and deleting them |

- `patterns` also covers data streams and aliases. The indices of the system, such as `.security`, are never
  included.
- `privileges` adds native privileges to a preset, or replaces it.
- `clusterPrivileges` applies to the whole cluster. Those that manage users, API keys or other secrets
  are not available. **Choose the others with care**: `manage`, for example, can change the settings of the
  cluster and restore snapshots.
- Every user can read the version of the cluster.
- The operator does not manage permissions in Kibana, or on single documents or fields.

**The permissions are exactly those of the resource.** The operator reverts manual changes to
the role, the role mapping and the user. If someone gives a user with a certificate another role, through
a role mapping that names it, the operator does not change that mapping, because others may use it. The status
names it. There are no `Database` resources for Elasticsearch, and `spec.grants` does not apply.

The ID of the resource is stored in the metadata of the role. **Do not remove it**: it is how
the operator recognises its own users.

## Using the credentials

`uri` is the address of the cluster. With a certificate:

```sh
curl "$(cat /credentials/uri)/shop-orders/_search" --cacert /credentials/ca.crt \
  --cert /credentials/tls.crt --key /credentials/tls.key
```

With a password, `uri` also contains the username and the password. Leave out the last line.

## Changing the password

```sh
kubectl annotate databaseuser <name> --overwrite \
  external-databases.mautadine.com/rotate-password="$(date +%s)"
```

`spec.passwordRotation.interval` does it on a schedule. Elasticsearch accepts one password per
user, so **requests fail until the pod reads the new one**. Certificates do not have this
problem.

If a certificate leaked, set another `spec.username`.

## Adopting

With `adoptionPolicy: Adopt`, the operator takes over an existing user. It replaces its password and its
roles, and revokes its API keys. It refuses:

- users of the server, such as `elastic`, and users who can manage others
- names of roles or role mappings that others use

## Deleting a user

Deleting the resource removes the role, the role mapping and the user. The operator also revokes the user's API
keys, which Elasticsearch would otherwise keep. **The indices stay.**

A certificate is valid until it expires, even if its user is deleted. It then has no
permissions, except those you gave to everyone, for example with a role mapping for the whole realm.

## Elastic Cloud Hosted

Support is experimental, because it was not tested on a real deployment.

- Only passwords work: `authMethods: [Password]`. The service has no PKI realms.
- Use the host name and port of the Elasticsearch endpoint, usually 443.
- Leave `tls.caRef` out, since the certificate comes from a public CA.

## Checking the result

| `Ready` reason of a cluster | Meaning |
|---|---|
| `Available` | The cluster can be managed |
| `UnsupportedServer` | It is not Elasticsearch, is older than 8.19, or its security is off. With `MTLS`, it can also lack the licence or the PKI realm. The message says which |
| `InsufficientPrivileges` | The operator's account lacks the privileges in the message |
| `ConnectionFailed` | The cluster is unreachable, or its certificate could not be verified |
| `AuthenticationFailed` | The cluster refused the credentials, or ignored the certificate |

The [PostgreSQL guide](postgresql.md#checking-the-result) lists the reasons that are the same
for all engines.
