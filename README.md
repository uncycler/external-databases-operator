# external-databases-operator

A Kubernetes operator that manages databases, users and permissions on database
servers it does not run, and delivers credentials that pods can mount directly.

> **Status: early development.** The operator manages databases and users on
> PostgreSQL, MySQL, MariaDB, MongoDB, SQL Server and ClickHouse, and users on Redis, Valkey,
> OpenSearch and Elasticsearch, with passwords or client certificates (mTLS). This includes Amazon RDS,
> Amazon Aurora and the Azure Database services. Cloud identities at AWS and Azure, Amazon DocumentDB,
> Azure DocumentDB, Azure Cosmos DB for MongoDB, Azure SQL Database, ClickHouse Cloud and Elastic Cloud
> Hosted are experimental. The API can still change between releases.

## Goals

- One API for PostgreSQL, MySQL, MariaDB, MongoDB, SQL Server, ClickHouse, Redis/Valkey,
  OpenSearch and Elasticsearch
- mTLS, passwords over verified TLS, Microsoft Entra ID and AWS IAM, declared per server and never
  silently downgraded
- One Secret per user, mounted as a normal volume

The full design, including what is out of scope and the delivery order, is in
[docs/design.md](docs/design.md).

## Installation with Helm

You need Kubernetes 1.30 or later, Helm 3.8 or later, and permission to create
CRDs and cluster roles. Install the operator once per cluster.

### Install

```sh
helm install external-databases-operator \
  oci://registry-1.docker.io/uncycler/external-databases-operator --version 0.0.2 \
  --namespace external-databases-operator-system --create-namespace --wait
```

Check that both replicas are ready:

```sh
kubectl get pods -n external-databases-operator-system
```

### Configure

List every setting with its default value:

```sh
helm show values oci://registry-1.docker.io/uncycler/external-databases-operator --version 0.0.2
```

Put your changes in a file, and add `--values values.yaml` to the install command.
For example, to limit which Secrets the operator can use, and to let the Prometheus
operator collect metrics:

```yaml
# values.yaml
secretAccess:
  clusterWide: false
  # Every namespace with a DatabaseServer or DatabaseUser. They must exist already.
  namespaces: [team-a, team-b]
metrics:
  serviceMonitor:
    enabled: true
```

### After the installation

- **Back up the client CA.** The operator creates it at the first start, in the
  Secret `external-databases-operator-client-ca`. If it is lost, every database
  server has to trust a new one.
- **Let database servers trust the CA**, if users log in with certificates. This
  prints it:

  ```sh
  kubectl get configmap external-databases-operator-client-ca \
    -n external-databases-operator-system -o jsonpath='{.data.ca\.crt}'
  ```

- **Declare your first server, database and user**, as shown in the
  [PostgreSQL](docs/engines/postgresql.md),
  [MySQL and MariaDB](docs/engines/mysql.md),
  [MongoDB](docs/engines/mongodb.md),
  [SQL Server](docs/engines/sqlserver.md),
  [ClickHouse](docs/engines/clickhouse.md),
  [Redis and Valkey](docs/engines/redis.md),
  [OpenSearch](docs/engines/opensearch.md), and
  [Elasticsearch](docs/engines/elasticsearch.md) guides.

### Upgrade

This updates the CRDs too. Pass your values file again:

```sh
helm upgrade external-databases-operator \
  oci://registry-1.docker.io/uncycler/external-databases-operator --version <version> \
  --namespace external-databases-operator-system --values values.yaml --wait
```

### Uninstall

```sh
helm uninstall external-databases-operator --namespace external-databases-operator-system
```

The CRDs and your resources stay in the cluster, and nothing changes on the
database servers. To remove everything, first delete your resources while the
operator still runs, so that it can clean up on the servers. Databases are only
dropped if their `deletionPolicy` is `Delete`. After uninstalling, delete the CRDs:

```sh
kubectl delete crd \
  databaseusers.external-databases.mautadine.com \
  databases.external-databases.mautadine.com \
  clusterdatabases.external-databases.mautadine.com \
  databaseservers.external-databases.mautadine.com \
  clusterdatabaseservers.external-databases.mautadine.com
```

[docs/installation.md](docs/installation.md) covers plain manifests without Helm,
signatures, your own CA and metrics.

## Documentation

- [Installation](docs/installation.md)
- [PostgreSQL](docs/engines/postgresql.md)
- [MySQL and MariaDB](docs/engines/mysql.md)
- [MongoDB](docs/engines/mongodb.md)
- [Amazon DocumentDB, Azure DocumentDB and Azure Cosmos DB for MongoDB](docs/engines/documentdb-cosmosdb.md)
- [SQL Server](docs/engines/sqlserver.md)
- [Azure SQL Database](docs/engines/azure-sql-database.md)
- [ClickHouse](docs/engines/clickhouse.md)
- [Redis and Valkey](docs/engines/redis.md)
- [OpenSearch](docs/engines/opensearch.md)
- [Elasticsearch](docs/engines/elasticsearch.md)
- [Logging in with a cloud identity](docs/cloud-identity.md), at AWS and Azure
- [Design](docs/design.md)
- [Releasing](docs/releasing.md)

## Development

You need Go (the version in [go.mod](go.mod) or later), Docker and make.

```sh
make manifests generate   # regenerate CRDs, RBAC and deepcopy code
make test                 # tests against a local API server and real databases in Docker
make lint                 # golangci-lint
make help                 # every other target
```

The tests also run SQL Server, Developer edition. By running them, you accept
[Microsoft's licence](https://go.microsoft.com/fwlink/?linkid=857698) for it.

## License

[Apache License 2.0](LICENSE)
