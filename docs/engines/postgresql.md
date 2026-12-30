# Preparing a PostgreSQL server

## Services at AWS and Azure

| Service | Supported |
|---|---|
| Amazon RDS for PostgreSQL and Amazon Aurora PostgreSQL | Yes, not tested on real servers yet |
| Azure Database for PostgreSQL, flexible server | Yes, not tested on real servers yet |
| Azure Database for PostgreSQL, elastic clusters | No. They have a single database, and refuse to create others |
| Azure Cosmos DB for PostgreSQL | No. Microsoft is retiring it |
| Amazon Aurora DSQL | No. It has a single database, and differs too much from PostgreSQL |

## Admin account

The operator does not need a superuser. Create a role that can manage roles and
databases:

```sql
CREATE ROLE external_databases_operator LOGIN CREATEROLE CREATEDB PASSWORD '...';
```

Store the password under the key `password` in a Secret, in the namespace of the
`DatabaseServer`, or in the operator's namespace for a `ClusterDatabaseServer`.

The Secret can also be one that another tool made. Name the keys if they differ, and leave out
`admin.username` if the Secret has it:

```yaml
admin:
  authMethod: Password
  secretRef: {name: existing, usernameKey: user, passwordKey: pass}
```

This works for every engine. At AWS and Azure, the operator can also log in
[without any password](../cloud-identity.md).

To use a client certificate instead, leave out the password and store `tls.crt`
and `tls.key`. The certificate's common name must be the role name.

## Server configuration

Turn on TLS in `postgresql.conf`. `ssl_ca_file` is only needed for client
certificates, and holds the CA that signs them:

```ini
ssl = on
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
ssl_ca_file = 'client-ca.crt'
```

Then accept only TLS connections in `pg_hba.conf`. The first matching line wins,
so this example lets one role log in with a certificate and all others with a
password:

```
# TYPE   DATABASE  USER                         ADDRESS  METHOD
hostssl  all       external_databases_operator  all      cert
hostssl  all       all                          all      scram-sha-256
```

The server's certificate must be valid for the host name in the resource. If a
private CA signed it, reference that CA in `spec.tls.caRef`.

## Client certificates for users

Users authenticate with certificates when `MTLS` is in the server's `authMethods`.

1. Fetch the CA certificate of the operator, and install it as `ssl_ca_file`:

   ```sh
   kubectl get configmap external-databases-operator-client-ca \
     -n external-databases-operator-system -o jsonpath='{.data.ca\.crt}' > client-ca.crt
   ```

   If `ssl_ca_file` already holds other CAs, append this one. Anyone with a
   certificate from any of these CAs can log in under the name it contains.

2. Ask for certificates in `pg_hba.conf`, then reload the configuration. When all
   users except the admin have one:

   ```
   # TYPE   DATABASE  USER                         ADDRESS  METHOD
   hostssl  all       external_databases_operator  all      scram-sha-256
   hostssl  all       all                          all      cert
   ```

To mix certificates and passwords, create a role for the users that must have a
certificate:

```sql
CREATE ROLE cert_users NOLOGIN;
GRANT cert_users TO external_databases_operator WITH ADMIN OPTION;
```

```
hostssl  all       external_databases_operator  all      scram-sha-256
hostssl  all       +cert_users                  all      cert
hostssl  all       all                          all      scram-sha-256
```

Then add `memberOf: [cert_users]` under `spec.postgresql` of these users. Keep the
line of the admin first, because the grant makes it a member as well.

**`pg_hba.conf` decides what a user must present.** With `cert`, a password never
works. With `scram-sha-256`, a certificate never works alone, and the operator
reports `AuthenticationFailed`. When a user moves from a password to a
certificate, the operator also removes its password.

## Checking the result

```sh
kubectl describe databaseserver <name>
```

| `Ready` reason | Meaning |
|---|---|
| `Available` | The server can be managed |
| `InvalidConfiguration` | A referenced Secret or ConfigMap is missing or incomplete |
| `ConnectionFailed` | The server is unreachable, or its certificate could not be verified |
| `AuthenticationFailed` | The server refused the credentials |
| `InsufficientPrivileges` | The admin role lacks `CREATEROLE` or `CREATEDB` |
| `EngineDisabled` | The operator runs without this engine |
| `AccessDenied` | The operator may not use Secrets in this namespace, see [installation](../installation.md#limit-access-to-secrets) |

A failed check is repeated every minute, so a fix shows up without changing the
resource.

## What happens to a database

For each `Database` or `ClusterDatabase`, the operator creates:

- a role without login, named `<database>_owner` by default, that owns the
  database. Its comment holds the ID of the resource. **Do not remove that
  text**: it is how the operator recognises its own databases.
- the database, from `template0`. Changes made to `template1` do not apply.
- the listed schemas and [extensions](#extensions).

New databases do not accept connections from every role, unlike PostgreSQL's
default. Removing a schema or an extension from the resource does not drop it.

If someone drops the database by hand, the operator creates it again, empty.

### Extensions

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata:
  name: shop
spec:
  serverRef: {name: pg}
  postgresql:
    schemas: [app]
    extensions:
      - name: pg_trgm
      - name: hstore
        schema: app
        version: "1.8"
```

- `schema` defaults to `public`, unless the extension chooses its own.
- Changing `version` updates the extension. Without it, the operator never updates one.
- List an extension after those that it requires.
- **Removing an extension from the list does not uninstall it**, because that can delete data.

The server decides what can be installed. The operator reports `ExtensionUnavailable` with the reason, and
still installs the others.

| Server | What the operator can install |
|---|---|
| Your own | Extensions that PostgreSQL marks as trusted, or all of them if the operator is a superuser |
| Amazon RDS and Aurora | Trusted ones. For others that RDS supports, run `GRANT rds_superuser TO external_databases_operator`. The parameter `rds.allowed_extensions` can limit both |
| Azure Database for PostgreSQL | Those listed in the server parameter `azure.extensions`, which is empty at first. The operator must be an admin of the server for some |

Some extensions, such as `pg_stat_statements`, also need the server parameter `shared_preload_libraries`, and a
restart.

### Adopting an existing database

Set `adoptionPolicy: Adopt`. The owner role becomes the owner of the database,
and the previous owner becomes a member of it, so applications keep working.
Access for other roles and the tables themselves are not changed.

An admin role that is not a superuser needs the previous owner's rights first:

```sql
GRANT previous_owner TO external_databases_operator;
```

### Deleting a database

By default, deleting the resource keeps the database. With
`deletionPolicy: Delete`, the database and its data are dropped, but only when:

- the resource owns it
- no `DatabaseUser` refers to it
- nobody is connected to it

| `Ready` reason | Meaning |
|---|---|
| `ExtensionUnavailable` | The server refused an extension. The rest is in place |
| `AlreadyExists` | The database or its owner role exists, and adoption was not requested |
| `OwnershipLost` | Another resource took the database over |
| `SettingsMismatch` | The existing database has another encoding or locale |
| `NotAllowed` | The database or role must not be managed, such as a template |
| `ServerNotFound`, `ServerDeleting` | The referenced server is missing or being deleted |
| `NamespaceNotAllowed` | The server's `allowedNamespaces` does not include the namespace |
| `DependentsExist` | Deletion waits for the resources in the message |
| `OperationFailed` | PostgreSQL refused a statement, see the message |

## What happens to a user

For each `DatabaseUser`, the operator creates a role named `<namespace>-<name>`
by default, and a Secret beside the resource. The ID of the resource is stored in
the comment of the role, as for databases.

The server only receives a hash of the password, never the password itself, so it
cannot appear in the server's logs.

### Permissions

| Preset | Allows |
|---|---|
| `ReadOnly` | Reading all tables, views and sequences |
| `ReadWrite` | The same, plus inserting, updating and deleting rows, and temporary tables |
| `Owner` | Everything in the database, including its schema |

- Presets cover all schemas, and objects created later by an `Owner`. Objects
  created by other roles are covered at the next check, within 10 minutes by
  default.
- An `Owner` acts as the owner role of the database, so whatever it creates
  belongs to that role. Several owners can therefore change each other's tables.
- `spec.postgresql` adds native privileges and memberships. If a grant names a
  table that does not exist yet, the user still gets its Secret, and the reason is
  `ObjectsMissing` until the table exists.

**The permissions are exactly those of the resource.** The operator reverts manual
changes on databases, schemas, tables, columns, sequences, functions, default
privileges and memberships. Adopting a user removes the permissions it had.

### Using the credentials

Mount the Secret as a volume:

```yaml
spec:
  containers:
    - name: app
      image: example.com/app
      env:
        # Only needed when the Secret contains ca.crt.
        - name: PGSSLROOTCERT
          value: /credentials/ca.crt
      volumeMounts:
        - name: credentials
          mountPath: /credentials
          readOnly: true
  volumes:
    - name: credentials
      secret:
        secretName: shop-api-postgres
```

With a client certificate, point the client at the files, and make them readable
for the group only. libpq refuses a key that everyone can read:

```yaml
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    fsGroup: 1000
  containers:
    - name: app
      env:
        - {name: PGSSLCERT, value: /credentials/tls.crt}
        - {name: PGSSLKEY, value: /credentials/tls.key}
        - {name: PGSSLROOTCERT, value: /credentials/ca.crt}
  volumes:
    - name: credentials
      secret:
        secretName: shop-api-postgres
        defaultMode: 0440
```

The certificate is renewed about 30 days before it expires. The files change by
themselves, but an application that reads them only once must be restarted before
then. For Java, add `PKCS12` to `spec.secret.formats`.

The key `uri` works with libpq and most drivers. Prefer a volume over environment
variables: a volume follows password changes, while variables keep the value from
when the pod started.

For other formats, add templates to the resource:

```yaml
spec:
  secret:
    templates:
      jdbc-url: "jdbc:postgresql://{{ .host }}:{{ .port }}/{{ .database }}?sslmode=verify-full"
```

To let other tools find or copy the Secret, give it labels and annotations:

```yaml
spec:
  secret:
    labels:
      team: shop
    annotations:
      reloader.stakater.com/match: "true"
```

The operator removes them from the Secret when you remove them here, and leaves
those added by others alone.

### Users with a cloud identity

On Amazon RDS, Aurora and Azure, users can log in with the identity of their pod instead of a password. See
[its guide](../cloud-identity.md#users).

### Changing the password

```sh
kubectl annotate databaseuser <name> --overwrite \
  external-databases.mautadine.com/rotate-password="$(date +%s)"
```

`spec.passwordRotation.interval` does it on a schedule. PostgreSQL accepts only
one password per user. Open connections continue, but new ones fail until the pod
reads the new Secret, which can take a minute or two.

If a password leaked, change it. If a certificate leaked, or to also end the open
sessions, set another `spec.username`: the operator creates the new user, then blocks and drops
the old one.

### Deleting a user

By default, deleting the resource blocks the login, ends the sessions, gives the
user's objects to the owner of each database, then drops the role. No data is
lost. If a step fails, the user stays blocked and the status says why.

| `Ready` reason | Meaning |
|---|---|
| `AuthMethodNotAllowed` | The server's `authMethods` does not include the method |
| `UsernameConflict` | The name is an admin account, or a user on another server has it, see the [design](../design.md#consequences-of-a-single-ca) |
| `ClientCAUnavailable` | The Secret with the client CA is missing or invalid |
| `DatabaseNotReady` | A referenced database is missing or not created yet |
| `ObjectsMissing` | A native grant names something that does not exist yet |
| `SecretConflict` | A Secret with the same name belongs to something else |
| `AuthenticationFailed` | The server refuses the new user, often because of `pg_hba.conf` |
