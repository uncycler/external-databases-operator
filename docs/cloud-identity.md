# Logging in with a cloud identity

The operator can log in to databases at AWS and Azure with the identity of its own pod, instead of a
password in a Secret. This is **experimental**: it was only tested against stand-ins for the services of
AWS and Azure, never on real accounts.

| `admin.authMethod` | Identity | Servers |
|---|---|---|
| `AWSIAM` | IRSA or EKS Pod Identity | PostgreSQL, MySQL and MariaDB on Amazon RDS, and Aurora |
| `EntraID` | Azure workload identity | Azure Database for PostgreSQL and MySQL, Azure SQL Database, Azure SQL Managed Instance |

**Applications cannot use this identity.** The operator only uses it to manage databases, users and
permissions. Its tokens are never stored, and users get their own credentials as usual.

## Who may use it

Anyone who can use the operator's identity can manage every server that trusts it. So by default, only a
`ClusterDatabaseServer` can use it, or a `DatabaseServer` in the operator's own namespace. To allow it for a
`DatabaseServer` elsewhere, list the namespaces in the values of the chart:

```yaml
cloudIdentity:
  namespaces: [team-a]
```

The server must have a certificate that can be verified, because it receives the token in clear text.

## AWS

1. Turn on IAM authentication for the server.

2. Create the operator's account. On PostgreSQL:

   ```sql
   CREATE ROLE external_databases_operator LOGIN CREATEROLE CREATEDB;
   GRANT rds_iam TO external_databases_operator;
   ```

   On MySQL and MariaDB, then give it the [usual permissions](engines/mysql.md):

   ```sql
   CREATE USER external_databases_operator IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS' REQUIRE SSL;
   ```

3. Allow a role to log in as that account. The resource ID starts with `db-`, or with `cluster-` on Aurora:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": "rds-db:connect",
       "Resource": "arn:aws:rds-db:eu-west-3:123456789012:dbuser:db-ABCDEFGHIJKL01234/external_databases_operator"
     }]
   }
   ```

4. Give that role to the ServiceAccount `external-databases-operator`, or the full name of your release.

   - **EKS Pod Identity:** create an association for the namespace and the ServiceAccount, then restart the
     operator.
   - **IRSA:** set the annotation in the values of the chart:

     ```yaml
     serviceAccount:
       annotations:
         eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/external-databases-operator
     ```

5. Store the [CA certificates of RDS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html)
   in the operator's namespace:

   ```sh
   curl -fsSo ca.crt https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
   kubectl create configmap rds-ca -n external-databases-operator-system --from-file=ca.crt
   ```

6. Declare the server:

   ```yaml
   apiVersion: external-databases.mautadine.com/v1alpha1
   kind: ClusterDatabaseServer
   metadata:
     name: rds
   spec:
     engine: PostgreSQL
     endpoints:
       - host: shop.abc123.eu-west-3.rds.amazonaws.com
     tls:
       caRef: {kind: ConfigMap, name: rds-ca}
     admin:
       username: external_databases_operator
       authMethod: AWSIAM
     authMethods: [Password]
     allowedNamespaces:
       names: [team-a]
   ```

Use the host name that AWS gave the server. IAM authentication does not work with your own DNS names.

| Optional setting | Meaning |
|---|---|
| `admin.awsIAM.roleARN` | A role to assume first, for example in the AWS account of the server |
| `admin.awsIAM.region` | The region of the server, if its host name does not have it |

A role in `roleARN` must trust the role of the operator, for `sts:AssumeRole`. The operator never uses the
identity of the node it runs on.

## Azure

1. Turn on the OIDC issuer and workload identity for the cluster.

2. Create a managed identity, with a federated credential for the ServiceAccount
   `external-databases-operator`, or the full name of your release, in the operator's namespace.

3. Make that identity the Microsoft Entra admin of the server. On Azure SQL, this can also be a group that
   has the identity as a member. If users have passwords, the server must accept these as well as Entra ID.

4. Set the client ID in the values of the chart:

   ```yaml
   serviceAccount:
     annotations:
       azure.workload.identity/client-id: 00112233-4455-6677-8899-aabbccddeeff
   podLabels:
     azure.workload.identity/use: "true"
   ```

5. Declare the server:

   ```yaml
   apiVersion: external-databases.mautadine.com/v1alpha1
   kind: ClusterDatabaseServer
   metadata:
     name: azure
   spec:
     engine: PostgreSQL
     endpoints:
       - host: shop.postgres.database.azure.com
     admin:
       username: external-databases-operator
       authMethod: EntraID
     authMethods: [Password]
     allowedNamespaces:
       names: [team-a]
   ```

`username` is the name of the managed identity, spelled exactly like in Azure. To use another identity for one
server, set `admin.entraID.clientID`. That one needs a federated credential for the ServiceAccount too.

**The host must be a name that Azure gave the server**, such as `*.postgres.database.azure.com`. The operator
sends its token nowhere else, because a token works on every server that trusts the identity.

## Checking the result

```sh
kubectl describe clusterdatabaseserver <name>
```

| `Ready` reason | Meaning |
|---|---|
| `Available` | The operator logged in |
| `NotAllowed` | This `DatabaseServer` may not use the operator's identity |
| `IdentityUnavailable` | AWS or Azure gave no token. The message says why |
| `AuthenticationFailed` | The server refused the token. Check the name of the account, and on AWS the policy |

## Testing a server without installing the operator

This creates and drops a database and a user, both named `edotest`. It takes a token from the command line of
AWS or Azure, for the account that the operator would use:

```sh
export TEST_CLOUD_POSTGRES_HOST=shop.postgres.database.azure.com TEST_CLOUD_POSTGRES_USERNAME=...
export TEST_CLOUD_POSTGRES_TOKEN="$(az account get-access-token --resource-type oss-rdbms --query accessToken -o tsv)"
go test ./internal/engine/postgresql -run TestCloudAccount -v
```

- On AWS, get the token from `aws rds generate-db-auth-token`, and set `TEST_CLOUD_POSTGRES_CA` to the file
  with the CA certificates of RDS.
- For MySQL, the variables start with `TEST_CLOUD_MYSQL`, and the package is `./internal/engine/mysql`. Also set
  `TEST_CLOUD_MYSQL_MARIADB=1` for MariaDB.
- For Azure SQL Database, see [its guide](engines/azure-sql-database.md#testing-with-your-own-server).
