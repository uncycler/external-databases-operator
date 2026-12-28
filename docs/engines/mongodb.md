# Preparing a MongoDB server

This guide covers `spec.engine: MongoDB`. The managed services that speak the same protocol are
separate engines, with fewer features. See
[Amazon DocumentDB, Azure DocumentDB and Azure Cosmos DB](documentdb-cosmosdb.md).

Tested versions: 7.0, 8.0, 8.3 and 9.0. Replica sets and sharded clusters work too, although the
automated tests use a single server.

## Server configuration

```yaml
# mongod.conf
net:
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongodb/tls/server.pem
    CAFile: /etc/mongodb/tls/client-ca.crt
    allowConnectionsWithoutCertificates: true
security:
  authorization: enabled
```

`allowConnectionsWithoutCertificates` lets users with a password connect without a certificate.
Leave it out if every client has one.

The server's certificate must be valid for the host name in the resource. If a private CA
signed it, reference that CA in `spec.tls.caRef`.

## The operator's account

Run this in `mongosh` as an administrator:

```js
const admin = db.getSiblingDB("admin");
admin.createRole({
  role: "externalDatabasesOperator",
  privileges: [
    { resource: { cluster: true }, actions: ["listDatabases"] },
    { resource: { db: "", collection: "" }, actions: [
      "changeCustomData", "changePassword", "createRole", "createUser", "dropDatabase", "dropRole", "dropUser",
      "grantRole", "revokeRole", "viewRole", "viewUser" ] },
    { resource: { db: "external_databases_operator", collection: "" }, actions: [
      "createCollection", "find", "insert", "remove", "update" ] },
  ],
  roles: [],
});
admin.createUser({
  user: "external_databases_operator_admin",
  pwd: "your-password",
  roles: ["externalDatabasesOperator"],
  mechanisms: ["SCRAM-SHA-256"],
});
```

Store the password under the key `password` in a Secret, in the namespace of the
`DatabaseServer`, or in the operator's namespace for a `ClusterDatabaseServer`.

The account cannot read or write the data of applications. But it can create users, so **it can
give itself any permission.** Protect its Secret accordingly.

`external_databases_operator` is a small database in which the operator records what it owns. **Do
not drop it**: the operator would no longer recognise its own databases and users.

To use a client certificate instead of a password, create the user in `$external`, and name it
after the whole subject of the certificate:

```js
db.getSiblingDB("$external").createUser({
  user: "CN=databases-admin,O=example",
  roles: [{ role: "externalDatabasesOperator", db: "admin" }],
});
```

Put the same text in `spec.admin.username`, with `authMethod: MTLS`, and store `tls.crt` and
`tls.key` in the Secret.

## Declaring the server and a database

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: mongodb
spec:
  engine: MongoDB
  endpoints:
    - host: mongodb-0.example.com
    - host: mongodb-1.example.com
  mongodb:
    replicaSet: rs0
  tls:
    caRef: {kind: ConfigMap, name: mongodb-ca}
  admin:
    username: external_databases_operator_admin
    authMethod: Password
    secretRef: {name: mongodb-admin}
  authMethods: [MTLS, Password]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata:
  name: shop
spec:
  serverRef: {name: mongodb}
```

- With several endpoints, set `replicaSet`. Clients then find the other members by themselves.
- If your address starts with `mongodb+srv://`, list its host as the only endpoint, without a
  port, and set `mongodb.srv: true`.

**MongoDB creates a database when data is first written.** Until then, the operator only
reserves the name, and the status of the `Database` says so. The operator never creates
collections or indexes.

## Client certificates for users

Users authenticate with certificates when `MTLS` is in the server's `authMethods`. Fetch the CA
certificate of the operator, add it to the file in `CAFile`, and restart the server:

```sh
kubectl get configmap external-databases-operator-client-ca \
  -n external-databases-operator-system -o jsonpath='{.data.ca\.crt}' > client-ca.crt
```

The user is named after the subject of the certificate, for example
`CN=shop-api,O=external-databases-operator`, in the database `$external`.

**The certificates of your own servers must have another organisation (`O`).** If members of a
cluster use certificates among themselves, MongoDB takes a client whose organisation fields match
for one of them, and gives it full access. The operator refuses its own admin certificate if that
happens, and a user is reported as unable to log in.

A user has either a password or a certificate, never both. After a change of method, the previous
one stops working.

## Permissions

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
spec:
  serverRef: {name: mongodb}
  grants:
    - databaseRef: {name: shop}
      access: ReadWrite
  mongodb:
    roles:
      - {role: read, database: catalog}
    privileges:
      - {database: stock, collection: items, actions: [find, update]}
```

| Access | Roles in the database |
|---|---|
| `ReadOnly` | `read` |
| `ReadWrite` | `readWrite`, which also covers collections and indexes |
| `Owner` | `readWrite` and `dbAdmin` |

`Owner` is not `dbOwner`, because that role can also create users.

- `roles` gives existing roles: `read`, `readWrite`, `dbAdmin`, `readAnyDatabase`,
  `clusterMonitor`, or a custom role of yours. The operator refuses other built-in roles, and
  custom roles that can change users, the server, or every database.
- `privileges` is for what no role covers. The operator puts these in a role that only this user
  has, named `edo_<username>`. Without `collection`, they apply to the whole database.
- `roles` and `privileges` take the names of databases on the server, not of `Database` resources.
  **Anyone who can create a `DatabaseUser` can therefore name any database**, apart from those of
  the server and the operator.

**The permissions are exactly those of the resource.** The operator reverts manual changes.

## Using the credentials

`uri` has the servers, the database of the first grant, and the way to log in. Give clients the
paths of the files as well. Users with a certificate always get `tls.pem`, with the certificate
and the key in one file, as MongoDB clients expect:

```sh
mongosh "$(cat /credentials/uri)" --tlsCAFile /credentials/ca.crt \
  --tlsCertificateKeyFile /credentials/tls.pem
```

Many drivers read these paths from the URI, so a template can add them:

```yaml
spec:
  secret:
    templates:
      MONGODB_URI: "{{ .uri }}&tlsCAFile=/credentials/ca.crt&tlsCertificateKeyFile=/credentials/tls.pem"
```

## Changing the password

```sh
kubectl annotate databaseuser <name> --overwrite \
  external-databases.mautadine.com/rotate-password="$(date +%s)"
```

`spec.passwordRotation.interval` does it on a schedule. **MongoDB accepts one password at a
time**, so new connections can fail until pods read the new Secret, usually within two minutes.
Certificates do not have this problem.

If a certificate leaked, set another `spec.username`.

## Deleting

- **User:** it is removed with its own role. Open connections lose their permissions at once.
- **Database:** it is kept by default. With `deletionPolicy: Delete`, the operator drops it with
  all its data.

| `Ready` reason | Meaning |
|---|---|
| `Available` | Everything matches the resource |
| `UnsupportedServer` | It is older than 7.0, does not ask users to log in, or is another product |
| `InsufficientPrivileges` | The operator's account lacks the actions in the message |
| `NotAllowed` | The role, user or database is one that the operator refuses to manage |
| `ObjectsMissing` | A role in `roles` does not exist yet. The other permissions are in place |

The [PostgreSQL guide](postgresql.md#checking-the-result) lists the reasons that are the same
for all engines.
