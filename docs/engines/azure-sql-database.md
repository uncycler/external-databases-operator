# Preparing Azure SQL Database

This guide covers `spec.engine: AzureSQLDatabase`. It is **experimental**: it was only tested on SQL
Server with a simulation of what differs, never on a real Azure server. Permissions, passwords and
deletion work as in the [SQL Server guide](sqlserver.md). This page covers the differences.

Azure SQL Managed Instance is not Azure SQL Database. Use the engine `SQLServer` for it.

## The operator's account

The operator logs in with a password, or with [its own workload identity](../cloud-identity.md#azure). For a
password, use the admin of the server, or an account with less access. Run this in the database `master`, as the admin:

```sql
CREATE LOGIN external_databases_operator WITH PASSWORD = 'your-password';
CREATE USER external_databases_operator FOR LOGIN external_databases_operator;
ALTER ROLE loginmanager ADD MEMBER external_databases_operator;
ALTER ROLE dbmanager ADD MEMBER external_databases_operator;
```

The firewall of the server must let the operator in.

## Declaring the server and a database

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: azure-sql
spec:
  engine: AzureSQLDatabase
  endpoints:
    - host: shop.database.windows.net
  admin:
    username: external_databases_operator
    authMethod: Password
    secretRef: {name: azure-sql-admin}
  authMethods: [EntraID, Password]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata:
  name: shop
spec:
  serverRef: {name: azure-sql}
  sqlserver:
    serviceObjective: S0
    maxSize: 250GB
```

| Setting | Meaning |
|---|---|
| `serviceObjective: S0` | What the database gets, and what it costs |
| `elasticPool: shared` | Puts the database in an existing pool instead |
| `maxSize: 250GB` | One of the sizes that the service objective offers. Optional |

- **The operator does not create a database without `serviceObjective` or `elasticPool`**, because
  Azure would choose what you pay.
- Manual changes to these settings are reverted. To let something else manage one, remove it from the
  resource.
- **The operator keeps serverless databases awake.** It connects to a database at every check. For one
  that should pause, set `spec.resyncInterval` of the server well above its auto-pause delay.

## Users with an identity of Entra ID

With `EntraID`, there is no password at all. The pod logs in with its own identity, through
[workload identity](https://azure.github.io/azure-workload-identity/). The operator never sees a token of the
pod, and the pod never gets the identity of the operator.

You need:

1. A Microsoft Entra admin on the Azure server.
2. A managed identity for the application, with a federated credential for the ServiceAccount of the
   pod.
3. Workload identity on the pod: the annotation `azure.workload.identity/client-id` on its
   ServiceAccount, and the label `azure.workload.identity/use: "true"` on the pod.

Then name the client ID of that identity:

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
spec:
  serverRef: {name: azure-sql}
  authMethod: EntraID
  entraID:
    clientID: 00112233-4455-6677-8899-aabbccddeeff
  grants:
    - databaseRef: {name: shop}
      access: ReadWrite
```

- **Check the client ID carefully.** Azure accepts any ID, and whoever has that identity gets the
  access.
- An identity can only have one user in each database, so one `DatabaseUser` per identity.
- The operator cannot log in as the pod. The condition `Authenticated` therefore stays `Unknown`,
  while `Ready` says that the user and its permissions exist.
- **Azure may refuse to create these users.** Microsoft's documentation is contradictory about whether
  an admin with a password can create them. If it cannot, `Ready` shows the error from Azure. Let the
  operator log in [with its own identity](../cloud-identity.md#azure) then.

The Secret holds nothing secret. `username` is the client ID, and `uri` works with the Go driver. For
.NET, use a template:

```yaml
spec:
  secret:
    templates:
      ado: "Server=tcp:{{ .host }},{{ .port }};Database={{ .database }};User ID={{ .username }};Authentication=Active Directory Workload Identity;Encrypt=True"
```

## Other differences

- **A user needs access to at least one database.** On Azure, it cannot log in to the server alone.
- The operator only looks for a user in the databases of its grants, past and present, which it lists
  in `status.databases`. It does not look in others, because that would wake up paused databases.
- Existing logins cannot be adopted. Databases can, as on SQL Server, and so can users of Entra ID.

## Testing with your own server

This creates and drops a small database, a login and a user, whose names start with `edotest`. **Azure
bills the database** while it exists, usually for a few minutes:

```sh
TEST_AZURE_SQL_HOST=shop.database.windows.net \
  TEST_AZURE_SQL_USERNAME=... TEST_AZURE_SQL_PASSWORD=... \
  TEST_AZURE_SQL_CLIENT_ID=... \
  go test ./internal/engine/sqlserver -run TestAzureAccount -v
```

To log in with an identity instead of a password, set `TEST_AZURE_SQL_TOKEN` to the result of
`az account get-access-token --resource https://database.windows.net/ --query accessToken -o tsv`.

`TEST_AZURE_SQL_CLIENT_ID` is optional, and can be the client ID of any identity in your tenant. It
shows whether Azure lets the operator create users of Entra ID.
