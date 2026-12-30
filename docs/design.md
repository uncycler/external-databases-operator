# Design

Status: agreed on 2026-12-28. For now, the operator manages databases and users on
PostgreSQL, MySQL, MariaDB, MongoDB, SQL Server and ClickHouse, and users on Redis, Valkey,
OpenSearch and Elasticsearch, with passwords or client certificates. Amazon DocumentDB, Azure
DocumentDB, Azure Cosmos DB, Azure SQL Database, ClickHouse Cloud and Elastic Cloud Hosted are
experimental.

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
- GCP IAM authentication
- Elastic Cloud Serverless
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

`Database` applies to PostgreSQL, MySQL, MariaDB, MongoDB, SQL Server and ClickHouse. Redis,
OpenSearch and Elasticsearch users reference a server directly.

### What `Database` manages

Owner and encoding/collation, plus schemas and extensions on PostgreSQL.
MongoDB creates a database only when data is first written, so the resource
records the name and says so in its status. On Azure SQL Database, the resource also sets what the
database costs.

### Permissions

- **Presets**, granted per database: `ReadOnly`, `ReadWrite`, `Owner`. A user can
  have several grants.
- **Engine block**, for native permissions: PostgreSQL schema and table grants,
  MySQL privileges, MongoDB roles, SQL Server roles and grants, ClickHouse privileges, Redis ACL rules,
  OpenSearch and Elasticsearch index and cluster permissions.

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

PostgreSQL, MySQL, MariaDB, MongoDB, SQL Server, ClickHouse, Redis/Valkey, OpenSearch and
Elasticsearch. Each is a Go package behind a common interface, compiled into the operator and enabled by a flag. The
interface separates the engine from the way its users are managed, so a
provider API can be added later.

MySQL and MariaDB are two engines in one package. They differ in how passwords are
stored, and only MySQL accepts two passwords for a while. A server that runs the other
product is reported.

Redis does not copy ACL users to replicas or other cluster nodes. A server
therefore accepts several endpoints, and Redis users are applied to every node.
The operator saves ACLs when the server has an ACL file. Otherwise it recreates
lost users at the next drift check and shows a warning in the status.

Redis users get a preset on key patterns, never the commands that administer the server.

On OpenSearch, a user is a role and a mapping with the same name, plus an internal user if it
has a password. The operator reports other roles mapped to the user, but does not change them.

On Elasticsearch, a user is a role, plus a native user if it has a password, or a role mapping if it has a
certificate. It is a separate engine, because its security API and its permissions differ from those of
OpenSearch. API keys outlive their user, so the operator revokes them when it drops or adopts a user.

Amazon DocumentDB, Azure DocumentDB and Azure Cosmos DB (RU) speak the protocol of MongoDB. They are
engines of their own in the same package, because they differ in what they allow, and each refuses
what its server cannot do:

- Azure DocumentDB only limits a user to one database through custom roles, which are in preview.
  The operator never falls back to the built-in roles, which cover every database.
- Cosmos DB gets databases and their throughput. Its users need the management API of Azure, which
  may come later.

They stay experimental until they are tested on real accounts.

SQL Server and Azure SQL Database are two engines in one package. On Azure, a session only sees one
database, nothing can be done in all databases at once, and some statements differ:

- The operator refuses to create a database there without a service objective or a pool, because Azure
  would choose the price.
- It only looks for users in the databases listed in the status of the resource, because connecting to a
  paused database would wake it up.
- It is experimental as well, since it was only tested against a simulation.

On SQL Server, a user is a login on the server and a user in each database. The operator never manages
rights on the whole server, and refuses logins that have any. A user that loses the preset `Owner`
also loses the schemas it owns. The server then drops the permissions of others on them, so the operator
puts these back in the same transaction.

On ClickHouse, the operator uses the HTTP interface. An account can only give privileges that it has
itself, so the operator's account can read all data. The operator refuses privileges that reach beyond
databases, such as reading files or other servers. If the resource names a cluster, changes apply to all
of its nodes, once if they share their users and on each node if they do not.

## Authentication

A server lists its allowed methods in order of preference. A user gets the first
one unless it selects another from the list. The operator tests the method and
reports failures. It never falls back to a weaker method on its own.

| Method | Engines in v1 |
|---|---|
| mTLS | All, except SQL Server, Azure SQL Database, Amazon DocumentDB, Azure DocumentDB and Cosmos DB |
| Microsoft Entra ID | PostgreSQL, MySQL and Azure SQL Database at Azure. For the operator, also SQL Server |
| Generated password over verified TLS | All |
| AWS IAM | PostgreSQL, MySQL and MariaDB on Amazon RDS, and Aurora |

- On MySQL and MariaDB, the certificate is a requirement attached to an account, not
  the identity itself. The account requires both the subject and the issuing CA, so
  other CAs that the server trusts cannot open it.
- MariaDB passwords use the plugin `ed25519`, which the database admin installs. The
  weaker `mysql_native_password` needs an explicit setting.
- On Redis and Valkey, certificate login needs a release that supports
  `tls-auth-clients-user`: Redis 8.6 or Valkey 9.0. Older releases get passwords only.
  They accept the certificate but use the `default` user, so the operator checks which
  user is logged in. It refuses certificates while `default` is open.
- On OpenSearch, a user with a certificate has no internal user, because that would add a
  password as another way in.
- Elasticsearch only accepts certificates with a paid licence or a trial. If the server resource lists `MTLS`
  without one, the resource reports it.
- On MongoDB, certificates also contain the organisation `external-databases-operator`. The server
  takes a client for a member of its cluster if the organisation fields of their certificates match.
- On MongoDB, users with a password and with a certificate are different users. The operator drops
  the one that is no longer needed.
- The cloud services that speak the protocol of MongoDB get passwords only.
- SQL Server has no login with a client certificate. It gets passwords only.
- ClickHouse only looks at the name in a certificate, from any CA that it trusts. The guide has the server
  trust no other CA than that of the operator.
- With Entra ID and AWS IAM, the pod logs in with its own identity and gets its own token. The operator only
  creates the user. It never handles a token of an application, and cannot check the login, which the status
  says.
- For Entra ID, the resource names the identity: by client ID on MySQL and Azure SQL Database, and by object
  ID on PostgreSQL. A missing ID is an error. On PostgreSQL and MySQL, the operator must use Entra ID too,
  because Azure only lets an Entra admin create such users.
- For AWS IAM, the resource names nothing, since the IAM policy says which pod gets a token for which user.
  Policies and pod identities belong to the platform team.
- Azure Database for MySQL has no documented way to change how an account logs in. The operator drops the
  account and creates it again, and records the client ID next to its owner.
- The operator itself logs in with a password or a certificate from a Secret, or with its own cloud
  identity: `AWSIAM` through IRSA or EKS Pod Identity, and `EntraID` through Azure workload identity. This
  identity is only for managing databases, users and permissions. Applications never get it or its tokens.
- Only cluster-wide servers may use the operator's identity by default, since whoever can use it can manage
  every server that trusts it. A token of Entra ID works on every such server, so the operator only sends
  it to host names of Azure. A token of AWS only works for one account on one host.
- The identity of the node is never used, so that a missing identity shows up as an error.

The server's certificate and hostname are always verified, with a configurable
CA. Turning this off requires an explicit `insecure` setting: `SkipVerify` keeps
TLS without verification, and `DisableTLS` removes it. Either one shows a
permanent warning in the status.

The operator's own admin access uses the same methods and references an existing
Secret where one is needed. Secrets for cluster-wide servers are read from the
operator's namespace. Each engine documents a least-privilege admin role.

## Certificates

The operator has one built-in CA for client certificates, which can be replaced
with a supplied one. The key is stored in the Secret
`external-databases-operator-client-ca`, in the operator's namespace only. The
certificate is published in a ConfigMap with the same name.

**The database admin makes each server trust the CA.** The operator publishes the
certificate, documents the setup per engine, and tests the result for each user.

If the Secret is lost after its certificate was published, the operator reports it
and does not create a new CA, because no server would trust it. **Back this Secret
up**, or be ready to update every server.

### Consequences of a single CA

Every server that trusts the CA accepts any valid certificate it signed, so the
username is the only barrier between servers. The operator refuses:

- a username that a `DatabaseUser` on another server already uses, when both
  servers accept certificates and at least one of the two users has one, unless
  the resource sets `allowSharedUsername`
- a certificate in the name of the admin account of any server, without exception

These checks cover one operator instance. Use a separate CA for each cluster.

### Lifetime and renewal

Client certificates last 90 days and are renewed after two thirds of that, so
after 60 days. The lifetime can be shortened per user.

Renewal does not invalidate an earlier certificate. If one leaks, change the
username, which removes the old database user.

### CA rotation

1. Someone asks for it by changing the annotation
   `external-databases.mautadine.com/rotate-ca` on the Secret. The operator
   creates the next CA and publishes both certificates within a minute.
2. The database admin installs the bundle on a server.
3. The platform team copies `status.nextClientCA` of that server to
   `spec.confirmedClientCA`. The operator then signs the certificates of its users
   with the next CA.
4. Once every server that accepts certificates is confirmed, the next CA replaces
   the current one, and servers no longer need to trust the old one.

On MySQL and MariaDB, an account accepts one CA at a time. In step 3, applications with
an earlier certificate cannot open new connections until they read the new one.

A fingerprint that does not belong to a CA of the operator is refused.

### Supplying a CA

Create the Secret, with `tls.crt` and `tls.key`, before the first start. The
operator then only reads it. To rotate it, add `next.crt` and `next.key`, follow
steps 2 and 3, then move them to `tls.crt` and `tls.key`. Do not let another tool
replace the key on its own, since that skips the confirmation of the servers.

## Credentials Secret

One Secret is created beside each `DatabaseUser` and mounted as a normal volume.

| Keys | Present |
|---|---|
| `type`, `host`, `port`, `username`, `database`, `uri`, `ca.crt` | Where they apply. On Azure SQL Database with Entra ID, `username` is the client ID |
| `native-uri` | ClickHouse, if the server resource has the port of the native protocol |
| `region` | AWS IAM |
| `password` | Password authentication |
| `tls.crt`, `tls.key` | mTLS |
| `tls.pem` | mTLS on MongoDB, or with the format `CombinedPEM` |
| `keystore.p12`, `keystore.password` | mTLS with the format `PKCS12`, for Java |

Custom Go templates can add more keys. Labels and annotations of the Secret are
configurable too.

### Password rotation

On demand, by changing the value of the annotation
`external-databases.mautadine.com/rotate-password`, or on a schedule that is off
by default. MySQL, ClickHouse, Redis and Valkey accept the old password for another hour.
PostgreSQL, MariaDB, OpenSearch, Elasticsearch, MongoDB and SQL Server cannot, so new connections may fail until the
pod reads the updated Secret.

## Lifecycle

- **Existing objects:** never taken over unless the resource opts in to adoption.
- **Proof of ownership:** the resource's ID is stored on the server, on PostgreSQL
  in the comment of the owner role, on MySQL, MariaDB, MongoDB and the services like it in a small
  database named `external_databases_operator`, on Redis and Valkey in a rule of the user that allows
  nothing, on OpenSearch in the description of the role, on Elasticsearch in its metadata. On SQL Server, it is in an extended property of
  the database, and in the SID of the login, which the operator derives from the ID and the name.
  On ClickHouse, it is in a setting of a role that nobody has. It is written before or with the object.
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
  fails, the user stays blocked and the status explains why. On MySQL and MariaDB,
  tables have no owner, but a user that defined views or routines stays blocked until
  they have another definer. On SQL Server, owned objects move to `dbo`, and a user stays without access
  while a procedure runs as that user. On ClickHouse, a user stays blocked while views run with its rights.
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
- The metrics `external_databases_user_certificate_expiry_timestamp_seconds` and
  `external_databases_client_ca_expiry_timestamp_seconds`, to alert on
- Credentials never appear in logs, events or status
- Helm chart and plain manifests, with signed multi-arch images. The chart is
  released with the app, with the same version, in the same Docker Hub repository
- Two replicas with leader election
- Secret access is cluster-wide by default, and the chart can limit it to listed
  namespaces

Supported Kubernetes and database versions are the ones their upstream projects
still maintain, tested in CI.

## Delivery order

1. PostgreSQL with password and mTLS, then the first `v1alpha1` release
2. MySQL and MariaDB
3. Redis and Valkey
4. OpenSearch
5. MongoDB
6. SQL Server
7. Cloud identities for the operator
8. Cloud identities for users
9. ClickHouse
10. Elasticsearch

Every engine must pass the same shared test suite against real servers in
containers.
