# Preparing a PostgreSQL server

## Admin account

The operator does not need a superuser. Create a role that can manage roles and
databases:

```sql
CREATE ROLE external_databases_operator LOGIN CREATEROLE CREATEDB PASSWORD '...';
```

Store the password under the key `password` in a Secret, in the namespace of the
`DatabaseServer`, or in the operator's namespace for a `ClusterDatabaseServer`.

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

A failed check is repeated every minute, so a fix shows up without changing the
resource.

## What happens to a database

For each `Database` or `ClusterDatabase`, the operator creates:

- a role without login, named `<database>_owner` by default, that owns the
  database. Its comment holds the ID of the resource. **Do not remove that
  text**: it is how the operator recognises its own databases.
- the database, from `template0`. Changes made to `template1` do not apply.
- the listed schemas and extensions. Without a superuser, only extensions that
  PostgreSQL marks as trusted can be installed.

New databases do not accept connections from every role, unlike PostgreSQL's
default. Removing a schema or an extension from the resource does not drop it.

If someone drops the database by hand, the operator creates it again, empty.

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
| `AlreadyExists` | The database or its owner role exists, and adoption was not requested |
| `OwnershipLost` | Another resource took the database over |
| `SettingsMismatch` | The existing database has another encoding or locale |
| `NotAllowed` | The database or role must not be managed, such as a template |
| `ServerNotFound`, `ServerDeleting` | The referenced server is missing or being deleted |
| `NamespaceNotAllowed` | The server's `allowedNamespaces` does not include the namespace |
| `DependentsExist` | Deletion waits for the resources in the message |
| `OperationFailed` | PostgreSQL refused a statement, see the message |
