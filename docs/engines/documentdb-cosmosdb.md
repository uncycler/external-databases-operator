# Amazon DocumentDB, Azure DocumentDB and Azure Cosmos DB

These services speak the protocol of MongoDB. Read the [MongoDB guide](mongodb.md) first: this one
only describes the differences.

> **Experimental.** These engines were written from the documentation of the services, and tested
> against simulations of them, not against real accounts. Try them on a test account first, and
> please report what you find. Their behaviour may change in any release.

| `spec.engine` | Service | Databases | Users | Certificates |
|---|---|---|---|---|
| `AmazonDocumentDB` | Amazon DocumentDB | Yes | Yes | No |
| `AzureDocumentDB` | Azure DocumentDB, once called Cosmos DB for MongoDB vCore | Yes | `ReadOnly` and `ReadWrite` | No |
| `CosmosDB` | Azure Cosmos DB for MongoDB, with request units (RU) | Yes, with throughput | No | No |

On all three, `authMethods` must be `[Password]`. The operator recognises the host names of these
services, and reports a server whose `engine` is the wrong one.

The operator records what it owns in a small database, `external_databases_operator`. **Do not
drop it.**

## Amazon DocumentDB

```yaml
spec:
  engine: AmazonDocumentDB
  endpoints:
    - host: shop.cluster-abc123.eu-west-1.docdb.amazonaws.com
  mongodb:
    replicaSet: rs0
  tls:
    caRef: {kind: ConfigMap, name: amazon-rds-ca}
  admin:
    username: <primary user>
    authMethod: Password
    secretRef: {name: documentdb-admin}
  authMethods: [Password]
```

- Put Amazon's
  [CA bundle](https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem) in the ConfigMap,
  under the key `ca.crt`.
- Use the primary user of the cluster. Another account must be able to list every database and its
  collections, manage users and roles, drop databases, and write to
  `external_databases_operator`.
- `privileges` needs custom roles, which a cluster limits to 100. Elastic clusters have none.
- `uri` has `retryWrites=false`, because most versions do not support retryable writes.

## Azure DocumentDB

```yaml
spec:
  engine: AzureDocumentDB
  endpoints:
    - host: shop.global.mongocluster.cosmos.azure.com
  mongodb:
    srv: true
  admin:
    username: <administrator>
    authMethod: Password
    secretRef: {name: documentdb-admin}
  authMethods: [Password]
```

- **Users need custom roles, which are a preview feature of Azure.** The built-in roles give access
  to every database, so the operator never uses them instead. If your cluster has no custom roles,
  users are refused with the reason `UnsupportedServer`.
- These roles can only find, insert, update and remove documents. `Owner` is therefore refused.
- A user needs at least one grant or privilege.
- A cluster accepts 100 users and roles.

## Azure Cosmos DB for MongoDB (RU)

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: cosmos
spec:
  engine: CosmosDB
  endpoints:
    - host: shop.mongo.cosmos.azure.com
  admin:
    username: shop            # the name of the account
    authMethod: Password
    secretRef: {name: cosmos-admin}   # its primary key, under the key "password"
  authMethods: [Password]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata:
  name: orders
spec:
  serverRef: {name: cosmos}
  cosmosdb:
    throughput:
      autoscaleMax: 4000
```

`throughput` is shared by the collections of the database, in request units per second:

| Setting | Meaning |
|---|---|
| `autoscaleMax: 4000` | Scales between 400 and 4000. At least 1000, in steps of 1000 |
| `manual: 400` | A fixed value. At least 400, in steps of 100 |
| none | The operator never sets or changes the throughput |

- If it is set, manual changes are reverted. To let something else manage it, remove the setting.
- **Shared throughput must be set when the database is created.** Cosmos DB does not allow adding it
  later. The status then has the reason `SettingsMismatch`.
- Changing between `manual` and `autoscaleMax` may be refused as well. Do it in the Azure portal,
  then change the resource.
- Collections and their shard keys belong to the application.
- **The records of the operator have a cost.** On an account with provisioned throughput, the
  collection in `external_databases_operator` takes the minimum that Azure charges for, usually
  400 RU/s. A serverless account only pays for the few requests.
- **There are no users.** Cosmos DB only creates them through the management API of Azure, which the
  operator does not use yet. A `DatabaseUser` is refused with the reason `NotAllowed`.

## Testing with your own account

This creates and drops a database and users whose names start with `edotest`:

```sh
TEST_CLOUD_PRODUCT="Azure DocumentDB" TEST_CLOUD_SRV=true \
  TEST_CLOUD_HOST=shop.global.mongocluster.cosmos.azure.com \
  TEST_CLOUD_USERNAME=... TEST_CLOUD_PASSWORD=... \
  go test ./internal/engine/mongodb -run TestCloudAccount -v
```

The other products are `Amazon DocumentDB` and `Azure Cosmos DB`. `TEST_CLOUD_CA_FILE` is the path
of a CA bundle, if the service needs one.
