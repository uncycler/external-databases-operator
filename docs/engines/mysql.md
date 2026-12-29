# Preparing a MySQL or MariaDB server

MySQL and MariaDB share this guide, but are two engines: set `spec.engine` to
`MySQL` or `MariaDB`. The operator reports a server that runs the other one.

Tested versions: MySQL 8.4 and 9.7, MariaDB 10.11, 11.4, 11.8 and 12.3.

## Admin account

The operator does not need `SUPER` or access to the server's files. It needs the
privileges it hands out, and the right to pass them on:

```sql
CREATE USER external_databases_operator IDENTIFIED BY '...' REQUIRE SSL;
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES,
  CREATE VIEW, SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, EXECUTE, TRIGGER, EVENT,
  LOCK TABLES, CREATE TEMPORARY TABLES, CREATE USER, PROCESS
  ON *.* TO external_databases_operator WITH GRANT OPTION;
```

It also has to end the sessions of users it deletes. On MySQL:

```sql
GRANT CONNECTION_ADMIN ON *.* TO external_databases_operator;
```

On MariaDB:

```sql
GRANT CONNECTION ADMIN ON *.* TO external_databases_operator;
```

**This account can read all data and change every user on the server.** Protect its
Secret accordingly.

Store the password under the key `password` in a Secret, in the namespace of the
`DatabaseServer`, or in the operator's namespace for a `ClusterDatabaseServer`.

To use a client certificate instead, create the account with an empty password and
`REQUIRE SUBJECT '/CN=external_databases_operator' AND ISSUER '...'`, and store
`tls.crt` and `tls.key`. Without the issuer, a certificate with this name from any
CA the server trusts is enough.

## Server configuration

Turn on TLS, and refuse connections without it. `ssl_ca` is only needed for client
certificates, and holds the CAs that sign them:

```ini
[mysqld]
ssl_cert = /etc/mysql/tls/server.crt
ssl_key = /etc/mysql/tls/server.key
ssl_ca = /etc/mysql/tls/client-ca.crt
require_secure_transport = ON
```

The server's certificate must be valid for the host name in the resource. If a
private CA signed it, reference that CA in `spec.tls.caRef`.

### Passwords on MariaDB

MariaDB's default password hash is weak, so the operator uses the plugin `ed25519`.
Install it once per server:

```sql
INSTALL SONAME 'auth_ed25519';
```

Clients need to support it as well. MariaDB's own clients and connectors do. If one of
yours does not, choose the older method, for all users of the server:

```yaml
spec:
  mysql:
    passwordPlugin: mysql_native_password
```

MySQL always uses `caching_sha2_password`, and needs no setup.

### Client certificates for users

Users authenticate with certificates when `MTLS` is in the server's `authMethods`.
Many managed services do not let you change `ssl_ca`. Use passwords there.

1. Fetch the CA certificate of the operator, and add it to the file in `ssl_ca`:

   ```sh
   kubectl get configmap external-databases-operator-client-ca \
     -n external-databases-operator-system -o jsonpath='{.data.ca\.crt}' > client-ca.crt
   ```

2. Load it without a restart, with `ALTER INSTANCE RELOAD TLS` on MySQL or
   `FLUSH SSL` on MariaDB.

The account of such a user has no password. It only accepts a certificate with the
user's name, signed by the CA of the operator. Certificates from other CAs in `ssl_ca`
do not work, even with the right name.

**During a [CA rotation](../design.md#ca-rotation), an account accepts one CA at a
time.** When you set `confirmedClientCA`, the operator moves every user of the server
to the new CA. Open connections continue, but new ones fail until the pod has read the
new certificate, which can take a minute or two. Restart applications that only read
their certificate at the start.

A supplied CA works best with a simple name. If its name has a `/` or `+`, servers
that do not use OpenSSL 3 can refuse its certificates.

## Example

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: mysql
spec:
  engine: MySQL
  endpoints:
    - host: mysql.example.com
  tls:
    caRef:
      kind: ConfigMap
      name: mysql-server-ca
  admin:
    username: external_databases_operator
    authMethod: Password
    secretRef:
      name: mysql-admin
  authMethods:
    - MTLS
    - Password
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata:
  name: shop
spec:
  serverRef:
    name: mysql
  mysql:
    characterSet: utf8mb4
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
spec:
  serverRef:
    name: mysql
  grants:
    - databaseRef:
        name: shop
      access: ReadWrite
```

Check the result with `kubectl describe`. A failed check is repeated every minute.

| `Ready` reason of a server | Meaning |
|---|---|
| `Available` | The server can be managed |
| `UnsupportedServer` | It runs the other product, is too old, or lacks the password plugin |
| `InsufficientPrivileges` | The admin account lacks the privileges in the message |
| `ConnectionFailed` | The server is unreachable, offers no TLS, or its certificate could not be verified |
| `AuthenticationFailed` | The server refused the credentials |

The [PostgreSQL guide](postgresql.md#checking-the-result) lists the reasons that are
the same for all engines.

## How the operator recognises what it owns

On first use, the operator creates the database `external_databases_operator` with one
table, `owned`. It lists the databases and users that belong to a resource.

**Include it in your backups, and do not edit it.** If it is lost, the operator no
longer changes or drops anything it created before. Each resource reports
`AlreadyExists` until you set `adoptionPolicy: Adopt`. A user whose resource you
delete in the meantime stays on the server and can still log in.

## What happens to a database

- `characterSet` and `collation` are defaults for new tables. Changing them does not
  convert existing tables.
- With `adoptionPolicy: Adopt`, an existing database is managed as it is.
- By default, deleting the resource keeps the database. With `deletionPolicy: Delete`,
  the database and its data are dropped, unless a `DatabaseUser` refers to it or a
  session has it selected. Sessions that use it without selecting it are not noticed.

## What happens to a user

The operator creates the account `'<namespace>-<name>'@'%'` by default, shortened with a
hash if it exceeds the 32 characters that MySQL allows. The account is locked until its
credentials are set, and always requires TLS. The server only receives a hash of the
password.

A name that also has accounts for certain hosts, such as `'app'@'10.0.0.1'`, is refused
with `NotAllowed`. The server would prefer those accounts, with other permissions.

### Permissions

| Preset | Allows |
|---|---|
| `ReadOnly` | Reading all tables and views |
| `ReadWrite` | The same, plus changing rows, locking tables, temporary tables and running routines |
| `Owner` | The same, plus creating, changing and dropping tables, views, routines, triggers and events |

For anything finer, `spec.mysql` adds native privileges on a database or on some of its
tables:

```yaml
spec:
  mysql:
    grants:
      - databaseRef:
          name: shop
        tables: [orders]
        privileges: [SELECT, INSERT]
```

If a table does not exist yet, the user still gets its Secret, and the reason is
`ObjectsMissing` until the table exists.

**The permissions are exactly those of the resource.** The operator removes all others,
including roles. On MySQL, it may not remove a role that someone else granted. It then
reports the role, and the command to remove it.

### Using the credentials

Mount the Secret as a volume. MySQL clients have no common way to put TLS settings in a
URI, so `uri` does not contain any. **Set them in the client**, or it may connect
without checking the server.

A template can write a file with all settings, for the command line clients and the
libraries that read option files. For a user with a certificate, on MySQL:

```yaml
spec:
  secret:
    templates:
      my.cnf: |
        [client]
        host = {{ .host }}
        port = {{ .port }}
        user = {{ .username }}
        ssl-mode = VERIFY_IDENTITY
        ssl-ca = /credentials/ca.crt
        ssl-cert = /credentials/tls.crt
        ssl-key = /credentials/tls.key
```

```sh
mysql --defaults-file=/credentials/my.cnf
```

For MariaDB's clients, replace `ssl-mode = VERIFY_IDENTITY` with
`ssl-verify-server-cert`. For a user with a password, replace the last two lines with
`password = {{ .password }}`.

For Java, add `PKCS12` to `spec.secret.formats`.

### Users with a cloud identity

On Amazon RDS, Aurora and Azure, users can log in with the identity of their pod instead of a password. See
[its guide](../cloud-identity.md#users).

### Changing the password

```sh
kubectl annotate databaseuser <name> --overwrite \
  external-databases.mautadine.com/rotate-password="$(date +%s)"
```

`spec.passwordRotation.interval` does it on a schedule.

- On MySQL, the previous password keeps working for one hour, so pods have time to read
  the new one.
- MariaDB accepts one password per user. New connections fail until the pod reads the
  new Secret, which can take a minute or two.

**If a password leaked on MySQL, delete the Secret instead.** The operator writes a new
one, and the previous password stops working at once. If a certificate leaked, or to
also end the open sessions, set another `spec.username`.

### Deleting a user

Deleting the resource blocks the login, ends the sessions, then drops the account.

Views, routines, triggers and events run with the rights of the user that created them,
and break without it. If the user created any, it stays blocked but is not dropped, they
keep working, and the status lists them. Drop them or give them another definer, and the
operator finishes by itself.
