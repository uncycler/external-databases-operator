# Preparing a SQL Server

This guide covers `spec.engine: SQLServer`. Azure SQL Database is a separate engine. See
[Azure SQL Database](azure-sql-database.md).

Tested versions: 2019, 2022 and 2025. SQL Server 2017 is accepted, but not tested. Amazon RDS for
SQL Server and Azure SQL Managed Instance should work, but are not tested either.

**SQL Server has no login with a client certificate**, so users get passwords. They are always sent
over TLS.

## Server configuration

The server needs a certificate that is valid for the host name in the resource. On Linux:

```ini
# /var/opt/mssql/mssql.conf
[network]
tlscert = /etc/mssql/tls/server.crt
tlskey = /etc/mssql/tls/server.key
tlsprotocols = 1.2
forceencryption = 1
```

If a private CA signed the certificate, reference that CA in `spec.tls.caRef`.

`forceencryption` makes the server refuse clients without TLS. The operator cannot require it per
user, so this setting is the only thing that protects the passwords of careless clients.

The server must accept logins with a password (mixed mode). That is always the case on Linux.

## The operator's account

On SQL Server 2022 and later:

```sql
CREATE LOGIN external_databases_operator WITH PASSWORD = 'your-password';
ALTER SERVER ROLE ##MS_LoginManager## ADD MEMBER external_databases_operator;
ALTER SERVER ROLE ##MS_DatabaseManager## ADD MEMBER external_databases_operator;
```

On earlier versions:

```sql
CREATE LOGIN external_databases_operator WITH PASSWORD = 'your-password';
GRANT ALTER ANY LOGIN TO external_databases_operator;
GRANT CREATE ANY DATABASE TO external_databases_operator;
```

Optionally, let it end the sessions of the users it removes:

```sql
GRANT VIEW SERVER STATE TO external_databases_operator;
GRANT ALTER ANY CONNECTION TO external_databases_operator;
```

Without this, a removed user loses its access at once, but its login stays, disabled, until its last
session closes. `VIEW SERVER STATE` also shows the queries of everyone.

Store the password under the key `password` in a Secret, in the namespace of the `DatabaseServer`,
or in the operator's namespace for a `ClusterDatabaseServer`.

On Azure SQL Managed Instance, the operator can also log in
[with its own identity](../cloud-identity.md#azure).

**Never use `sa` or a member of `sysadmin` or `securityadmin`.** Even so, protect this Secret:

- The account owns the databases it creates, so it can read their data.
- It can change the password of any login that is not an administrator.
- With `##MS_DatabaseManager##`, it can drop any database. The operator only drops its own.

## Declaring the server and a database

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: sqlserver
spec:
  engine: SQLServer
  endpoints:
    - host: sql.example.com
  tls:
    caRef: {kind: ConfigMap, name: sqlserver-ca}
  admin:
    username: external_databases_operator
    authMethod: Password
    secretRef: {name: sqlserver-admin}
  authMethods: [Password]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata:
  name: shop
spec:
  serverRef: {name: sqlserver}
  sqlserver:
    collation: Latin1_General_100_CI_AS_SC_UTF8
```

- `collation` is optional, and cannot be changed later.
- Named instances are not looked up. Set the `port` of the instance.
- The operator records the owner of a database in an extended property of the database, named
  `external-databases-operator`. **Do not remove it**: the operator would no longer recognise the
  database.

## Permissions

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
spec:
  serverRef: {name: sqlserver}
  grants:
    - databaseRef: {name: shop}
      access: ReadWrite
  sqlserver:
    roles:
      - databaseRef: {name: stock}
        role: auditors
    grants:
      - databaseRef: {name: stock}
        schema: sales
        objects: [orders]
        permissions: [SELECT, INSERT]
```

| Access | Permissions in the database |
|---|---|
| `ReadOnly` | The role `db_datareader` |
| `ReadWrite` | Also `db_datawriter`, and `EXECUTE` on every procedure and function |
| `Owner` | Also `db_ddladmin`, to create and change tables, schemas and code |

`Owner` is never `db_owner`, which can also manage users and drop the database.

**Only give `Owner` to applications you trust with the whole database.** Microsoft warns that a
member of `db_ddladmin` can change code that a more powerful account runs later, and get its rights.

- `roles` gives existing roles. The operator refuses those that can administer the database or its
  users, also through another role.
- `grants` covers the whole database, a `schema`, or some `objects` in it.
- Objects and roles that do not exist yet are listed in the status, and granted once they do.

**The permissions are exactly those of the resource.** The operator reverts manual changes. It cannot
take back rights on the whole server, such as `sysadmin`, so it reports a login that has any.

A user keeps the schemas it creates while it has `Owner`. After that, they go to `dbo`, and the
permissions of others on them stay as they were.

## Using the credentials

`uri` is understood by clients in Go and a few others. Most clients of SQL Server want another
format, which templates can provide:

```yaml
spec:
  secret:
    templates:
      ado: "Server=tcp:{{ .host }},{{ .port }};Database={{ .database }};User ID={{ .username }};Password={{ .password }};Encrypt=True"
      jdbc: "jdbc:sqlserver://{{ .host }}:{{ .port }};databaseName={{ .database }};user={{ .username }};password={{ .password }};encrypt=true"
```

`ca.crt` has the CA of the server, if you configured one. On Linux, ODBC and .NET read it from the
variable `SSL_CERT_FILE`, which replaces the CAs of the system for the whole process:

```sh
export SSL_CERT_FILE=/credentials/ca.crt SQLCMDPASSWORD="$(cat /credentials/password)"
sqlcmd -S "tcp:$(cat /credentials/host),$(cat /credentials/port)" \
  -d "$(cat /credentials/database)" -U "$(cat /credentials/username)"
```

Do not use `TrustServerCertificate`, which accepts any server.

## Changing the password

```sh
kubectl annotate databaseuser <name> --overwrite \
  external-databases.mautadine.com/rotate-password="$(date +%s)"
```

`spec.passwordRotation.interval` does it on a schedule. **SQL Server accepts one password at a
time**, so new connections can fail until pods read the new Secret, usually within two minutes. Open
connections keep working.

The operator turns off the password policy of the server for its logins. Their passwords are random,
and the policy would let anyone lock a user out with a few wrong attempts.

## Adopting

**A database** can be adopted once the operator controls it:

```sql
USE shop;
CREATE USER external_databases_operator FOR LOGIN external_databases_operator;
ALTER ROLE db_owner ADD MEMBER external_databases_operator;
```

**A login** is replaced by a new one with the same name, because the operator recognises its logins by
their SID, which cannot be changed. The users in databases are connected to the new login in the same
transaction. The operator refuses if:

- the login has rights on the whole server, or owns a database
- there are databases that the operator does not control, because the login could have users there
- the login has open sessions that the operator may not end

Users of the login in system databases, such as `msdb`, and jobs of SQL Server Agent that it owns are
not carried over. Check for these first.

## Deleting

- **User:** login is blocked first, and what the user owns in databases goes to `dbo`. If a procedure
  has `EXECUTE AS` with its name, the user stays without any access until you change the procedure.
- **Database:** it is kept by default. With `deletionPolicy: Delete`, the operator drops it with all
  its data, unless it is in use.

| `Ready` reason | Meaning |
|---|---|
| `Available` | Everything matches the resource |
| `UnsupportedServer` | It is older than 2017, or it is Azure SQL Database |
| `InsufficientPrivileges` | The operator's account lacks the permissions in the message |
| `NotAllowed` | The role, user or database is one that the operator refuses to manage |
| `ObjectsMissing` | A role, schema or object does not exist yet. The other permissions are in place |

The [PostgreSQL guide](postgresql.md#checking-the-result) lists the reasons that are the same
for all engines.
