# Design

Status: agreed on 2026-12-28. For now, the operator manages databases and users with
passwords on PostgreSQL. mTLS comes next.

## Purpose

external-databases-operator manages logical databases, users and permissions on
database servers it does not run. It offers one API across engines, uses the
authentication method declared for each server, and delivers credentials that a
pod can mount directly.

A server is any reachable endpoint: a VM, a managed cloud service, or a database
run in Kubernetes by another operator. The operator never provisions servers.

### Not in v1

- Services whose users are managed through a provider API, such as MongoDB Atlas
  or AWS ElastiCache
- Azure Entra and GCP IAM authentication
- MariaDB and Elasticsearch
- A webhook that injects credentials into pods
- Out-of-process engine plugins
- Certificate revocation lists
- Tables and schema migrations

## API

Group and version: `external-databases.mautadine.com/v1alpha1`

| Kind | Scope | Role |
|---|---|---|
| `DatabaseServer` | Namespaced | Endpoints, engine, admin access, allowed authentication methods |
| `ClusterDatabaseServer` | Cluster | The same, usable from the namespaces in `allowedNamespaces` |
| `Database` | Namespaced | Logical database |
| `ClusterDatabase` | Cluster | The same, usable from the namespaces in `allowedNamespaces` |
| `DatabaseUser` | Namespaced | User, permissions and generated Secret |

The platform team creates these resources. A resource may reference others in its
own namespace, or cluster-wide ones that allow its namespace. Without
`allowedNamespaces`, a cluster-wide resource allows no namespace. A
`ClusterDatabase` can only reference a `ClusterDatabaseServer`.

`Database` applies to PostgreSQL, MySQL and MongoDB. Redis and OpenSearch users
reference a server directly.

### What `Database` manages

Owner and encoding/collation, plus schemas and extensions on PostgreSQL.
MongoDB creates a database only when data is first written, so the resource
records the name and says so in its status.

### Permissions

- **Presets**, granted per database: `ReadOnly`, `ReadWrite`, `Owner`. A user can
  have several grants.
- **Engine block**, for native permissions: PostgreSQL schema and table grants,
  MongoDB roles, Redis ACL rules, OpenSearch index and cluster permissions.

At most one engine block is allowed, checked at admission. A block that does not
match the server's engine is reported in the status.

### Usernames

The default is `<namespace>-<name>`, and `spec.username` overrides it.

- A default name that exceeds the engine's limit is shortened and given a stable
  hash. An explicit name that is too long is rejected.
- Limits: 32 characters on MySQL, 63 bytes on PostgreSQL, and 64 characters for a
  certificate CN.
- The final name appears in the status and in the Secret.

## Engines

PostgreSQL, MySQL, MongoDB, Redis/Valkey and OpenSearch. Each is a Go package
behind a common interface, compiled into the operator and enabled by a flag. The
interface separates the engine from the way its users are managed, so a
provider API can be added later.

Redis does not copy ACL users to replicas or other cluster nodes. A server
therefore accepts several endpoints, and Redis users are applied to every node.
The operator saves ACLs when the server has an ACL file. Otherwise it recreates
lost users at the next drift check and shows a warning in the status.

## Authentication

A server lists its allowed methods in order of preference. A user gets the first
one unless it selects another from the list. The operator tests the method and
reports failures. It never falls back to a weaker method on its own.

| Method | Engines in v1 |
|---|---|
| mTLS | All |
| Generated password over verified TLS | All |
| AWS IAM | RDS PostgreSQL and MySQL |

- On MySQL, the certificate is a requirement attached to an account, not the
  identity itself.
- On Redis and Valkey, certificate login needs a release that supports
  `tls-auth-clients-user`. Older releases get passwords only.
- With AWS IAM, the operator configures the database user. IAM policies and pod
  identity belong to the platform team, and the application generates its token.

The server's certificate and hostname are always verified, with a configurable
CA. Turning this off requires an explicit `insecure` setting: `SkipVerify` keeps
TLS without verification, and `DisableTLS` removes it. Either one shows a
permanent warning in the status.

The operator's own admin access uses the same methods and references an existing
Secret where one is needed. Secrets for cluster-wide servers are read from the
operator's namespace. Each engine documents a least-privilege admin role.

## Certificates

The operator has one built-in CA, which can be replaced with a supplied one. The
key is stored in a Secret in the operator's namespace only.

**The database admin makes each server trust the CA.** The operator publishes the
CA certificate, documents the setup per engine, and tests the result.

### Consequences of a single CA

Every server that trusts the CA accepts any valid certificate it signed, so the
username is the only barrier between servers. For mTLS users the operator refuses:

- a username already used by a `DatabaseUser` on another server, unless the
  resource explicitly allows it
- a username that matches the admin account of any server

These checks cover one operator instance. Use a separate CA for each cluster.

### Lifetime and rotation

Client certificates last 90 days and are renewed after 60. The lifetime can be
shortened per user.

CA rotation:

1. The operator publishes a bundle with the old and new CA certificates.
2. The database admin installs the bundle on a server.
3. The platform team confirms that server, and the operator signs its client
   certificates with the new CA.
4. The old CA is retired once every server is confirmed.

Renewal does not invalidate an earlier certificate. If one leaks, change the
username, which removes the old database user.

## Credentials Secret

One Secret is created beside each `DatabaseUser` and mounted as a normal volume.

| Keys | Present |
|---|---|
| `type`, `host`, `port`, `username`, `database`, `uri`, `ca.crt` | Where they apply |
| `password` | Password authentication |
| `tls.crt`, `tls.key` | mTLS |

Optional outputs are a combined PEM file for MongoDB clients, PKCS#12 for Java,
and custom Go templates.

### Password rotation

On demand, by changing the value of the annotation
`external-databases.mautadine.com/rotate-password`, or on a schedule that is off
by default. MySQL 8 and Redis accept the
old and new passwords during an overlap. PostgreSQL and MongoDB do not, so new
connections may fail until the pod reads the updated Secret.

## Lifecycle

- **Existing objects:** never taken over unless the resource opts in to adoption.
- **Proof of ownership:** the resource's ID is stored on the server, on PostgreSQL
  in the comment of the owner role. It is written before the database is created.
  Nothing without the right ID is ever changed or dropped, even if the status of
  the resource is lost or wrong.
- **Drift:** permissions are checked every 10 minutes by default, configurable per
  server, and manual changes are reverted.
- **Deleting a database:** the default is `Retain`. Dropping data requires
  `deletionPolicy: Delete`.
- **Withdrawn access:** when `allowedNamespaces` no longer includes the namespace
  of an existing user, the user reports it and keeps its access. Delete the user
  to end it.
- **Keeping a user:** with `Retain`, the user and its Secret both stay. A new
  resource can adopt them.
- **Deleting a user:** the default is `Delete`. Login is blocked and sessions are
  ended first. On PostgreSQL, owned objects move to a non-login owner role that
  the operator creates per database, then the user is dropped. If the transfer
  fails, the user stays blocked and the status explains why.
- **Dependents:** a finalizer blocks deletion of a server or database that is
  still referenced, and the status lists the dependents. The annotation
  `external-databases.mautadine.com/force-delete: "true"` removes a resource
  without waiting or cleaning up, for a server that is permanently gone.
- **Deleting a namespace:** Kubernetes may remove the admin Secret first, so
  resources that still need cleanup on the server get stuck. Delete them before
  the namespace, or force their removal.

## Operations

- A `Ready` condition, plus conditions for connection, authentication,
  permissions and credentials
- Kubernetes events, and Prometheus metrics that include certificate expiry
- Credentials never appear in logs, events or status
- Helm chart and plain manifests, with signed multi-arch images
- Two replicas with leader election
- Secret access is cluster-wide by default, and the chart can limit it to listed
  namespaces

Supported Kubernetes and database versions are the ones their upstream projects
still maintain, tested in CI.

## Delivery order

1. PostgreSQL with password and mTLS, then the first `v1alpha1` release
2. MongoDB
3. MySQL
4. Redis and Valkey
5. OpenSearch
6. AWS IAM

Every engine must pass the same shared test suite against real servers in
containers.
