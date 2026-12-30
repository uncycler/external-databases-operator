# Preparing a ClickHouse server

This guide covers `spec.engine: ClickHouse`: a single server, a cluster, and ClickHouse Cloud.

Tested versions: 25.8, 26.3, 26.8 and 26.12. Older ones are refused.

## Server configuration

The operator uses the HTTPS interface, so the server needs a certificate that is valid for the host
name in the resource. To let users log in with certificates, the server must also trust the
operator's client CA:

```xml
<!-- /etc/clickhouse-server/config.d/tls.xml -->
<clickhouse>
  <https_port>8443</https_port>
  <tcp_port_secure>9440</tcp_port_secure>
  <openSSL>
    <server>
      <certificateFile>/etc/clickhouse-server/certs/server.crt</certificateFile>
      <privateKeyFile>/etc/clickhouse-server/certs/server.key</privateKeyFile>
      <caConfig>/etc/clickhouse-server/certs/ca.crt</caConfig>
      <verificationMode>relaxed</verificationMode>
      <loadDefaultCAFile>false</loadDefaultCAFile>
    </server>
  </openSSL>
</clickhouse>
```

- `ca.crt` is the client CA. This prints it:

  ```sh
  kubectl get configmap external-databases-operator-client-ca \
    -n external-databases-operator-system -o jsonpath='{.data.ca\.crt}'
  ```

- `relaxed` checks the certificate of clients that send one, and still accepts passwords.
- **Keep `loadDefaultCAFile` off.** ClickHouse only looks at the name in a certificate. With the CAs of
  the system, a certificate from any of them, in the name of a user, would open that user.
- Close the ports without TLS, 8123 and 9000, to other machines. The operator cannot require TLS per
  user.

## The operator's account

Create it with an administrator that has every privilege:

```sql
CREATE USER external_databases_operator IDENTIFIED WITH sha256_password BY 'your-password';
GRANT CREATE USER, ALTER USER, DROP USER, CREATE ROLE, ALTER ROLE, DROP ROLE, ROLE ADMIN,
  SHOW ACCESS, KILL QUERY, CREATE DATABASE, DROP DATABASE
  ON *.* TO external_databases_operator;
GRANT SHOW, SELECT, INSERT, ALTER, CREATE TABLE, CREATE VIEW, CREATE DICTIONARY,
  DROP TABLE, DROP VIEW, DROP DICTIONARY, TRUNCATE, OPTIMIZE, dictGet
  ON *.* TO external_databases_operator WITH GRANT OPTION;
```

Store the password under the key `password` in a Secret, in the namespace of the `DatabaseServer`,
or in the operator's namespace for a `ClusterDatabaseServer`.

The operator can also log in with a certificate. Use `IDENTIFIED WITH ssl_certificate CN
'external_databases_operator'`, `authMethod: MTLS`, and a Secret with `tls.crt` and `tls.key`.

**Protect this Secret like that of an administrator.** ClickHouse only lets an account give privileges
that it has itself. So this one can read, change and drop the data of every database, and change the
password of every user created with SQL.

## Declaring the server and a database

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: clickhouse
spec:
  engine: ClickHouse
  endpoints:
    - host: clickhouse.example.com
  tls:
    caRef: {kind: ConfigMap, name: clickhouse-ca}
  admin:
    username: external_databases_operator
    authMethod: Password
    secretRef: {name: clickhouse-admin}
  authMethods: [MTLS, Password]
  clickhouse:
    nativePort: 9440
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata:
  name: analytics
spec:
  serverRef: {name: clickhouse}
```

- The port of the endpoint is that of the HTTPS interface, 8443 by default.
- `nativePort` is optional. It adds an address for the native protocol to the Secrets of users.
- Databases get the default engine of the server.
- The operator records what it owns in roles named `external_databases_operator/…`, which nobody has.
  **Do not remove them**: the operator would no longer recognise its databases and users.

## Clusters

Name the cluster as in `remote_servers` in the configuration of the server:

```yaml
spec:
  clickhouse:
    cluster: prod
```

Databases are then created and dropped on all nodes. **Without this setting, the operator only manages
the node it connects to.**

The account of the operator needs one more privilege, `GRANT CLUSTER ON *.* TO
external_databases_operator`. Add `ON CLUSTER prod` to the statements that create it, unless the nodes
share their users.

**We recommend sharing users through ClickHouse Keeper**, with the `replicated` storage in
`user_directories`. The operator detects it. If each node has its own users instead:

- The operator repeats its changes on all nodes at every check, so a node that you add gets the
  databases and users.
- It only compares permissions on the node it connects to. It does not notice a manual change on
  another node.

A node that is down applies the changes when it comes back.

Applications still choose whether their tables are replicated, with `ReplicatedMergeTree` and
`ON CLUSTER`. The operator does not give them the privilege `CLUSTER`, because it covers every
database.

## Permissions

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: collector
spec:
  serverRef: {name: clickhouse}
  grants:
    - databaseRef: {name: analytics}
      access: ReadWrite
  clickhouse:
    grants:
      - databaseRef: {name: analytics}
        tables: [events]
        privileges: [TRUNCATE, OPTIMIZE]
```

| Access | Privileges on the database |
|---|---|
| `ReadOnly` | `SHOW`, `SELECT`, `dictGet` |
| `ReadWrite` | Also `INSERT`, `ALTER UPDATE`, `ALTER DELETE` |
| `Owner` | Also `ALTER`, `TRUNCATE`, `OPTIMIZE`, and creating and dropping tables, views and dictionaries |

- `clickhouse.grants` covers the whole database, or some `tables`, which do not have to exist yet.
- Privileges that go beyond a database, such as `URL`, `S3` or `FILE`, are not available, not even to
  an `Owner`.
- Quotas, row policies and settings profiles are not managed.

**The privileges are exactly those of the resource.** The operator reverts manual changes, and takes
roles away. Privileges that you give to every user, in the configuration of the server, still apply.

## Using the credentials

`uri` holds the HTTPS address and `native-uri` the native one. Both contain the password, if there is
one.

**With a certificate**, clients must send `tls.crt` and `tls.key`. Over HTTPS, they must also say that
they use it, with a header:

```sh
curl --cacert /credentials/ca.crt --cert /credentials/tls.crt --key /credentials/tls.key \
  -H "X-ClickHouse-User: $(cat /credentials/username)" \
  -H "X-ClickHouse-SSL-Certificate-Auth: on" \
  "https://$(cat /credentials/host):$(cat /credentials/port)/?database=$(cat /credentials/database)" \
  --data-binary "SELECT currentUser()"
```

Check that the driver of your application supports this. If it does not, set `authMethod: Password` on
the user.

`clickhouse-client` reads the files from its configuration:

```xml
<!-- client.xml -->
<config>
  <openSSL>
    <client>
      <caConfig>/credentials/ca.crt</caConfig>
      <certificateFile>/credentials/tls.crt</certificateFile>
      <privateKeyFile>/credentials/tls.key</privateKeyFile>
    </client>
  </openSSL>
</config>
```

```sh
clickhouse-client --config-file client.xml --secure --port 9440 \
  --host "$(cat /credentials/host)" --user "$(cat /credentials/username)" \
  --database "$(cat /credentials/database)"
```

It does not accept `native-uri`, whose option `secure=true` is that of the Go driver.

`ca.crt` is only there if you configured a CA for the server.

## Changing the password

```sh
kubectl annotate databaseuser <name> --overwrite \
  external-databases.mautadine.com/rotate-password="$(date +%s)"
```

`spec.passwordRotation.interval` does it on a schedule. The old password works for another hour, so
that pods have time to read the new Secret.

## Adopting

With `adoptionPolicy: Adopt`, the operator takes over an existing database or user. It replaces the
credentials and permissions of the user. It refuses users that:

- come from the configuration files, which cannot be changed with SQL
- can only connect from some addresses, because it would lift that limit
- can manage other users

## Deleting

- **User:** login is blocked and its queries are stopped first. If views run with the rights of the
  user, it stays blocked until they have another definer:
  `ALTER TABLE <view> MODIFY SQL SECURITY DEFINER DEFINER = <other user>`.
- **Database:** it is kept by default. With `deletionPolicy: Delete`, the operator drops it with all
  its data. ClickHouse refuses while a table is larger than `max_table_size_to_drop`, 50 GB by default.

## ClickHouse Cloud

Support is experimental, because it was not tested on a real service.

- Only passwords work: `authMethods: [Password]`.
- Do not set `cluster`. The service copies databases and users to its nodes itself.
- Leave `tls.caRef` out, since the certificate comes from a public CA.
- Allow the addresses of your Kubernetes cluster in the IP access list of the service.

## Checking the result

| `Ready` reason | Meaning |
|---|---|
| `Available` | Everything matches the resource |
| `UnsupportedServer` | It is older than 25.8, does not know the cluster, or cannot create users with SQL |
| `InsufficientPrivileges` | The operator's account lacks the privileges in the message |
| `NotAllowed` | The user or database is one that the operator refuses to manage |

The [PostgreSQL guide](postgresql.md#checking-the-result) lists the reasons that are the same
for all engines.
