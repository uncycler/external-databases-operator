# Logging in with a cloud identity

The operator can log in to databases at AWS and Azure with the identity of its own pod, instead of a
password in a Secret. Applications can do the same with theirs, see [Users](#users). This is **experimental**: it was only tested against stand-ins for the services of
AWS and Azure, never on real accounts.

| `admin.authMethod` | Identity | Servers |
|---|---|---|
| `AWSIAM` | IRSA or EKS Pod Identity | PostgreSQL, MySQL and MariaDB on Amazon RDS, and Aurora |
| `EntraID` | Azure workload identity | Azure Database for PostgreSQL and MySQL, Azure SQL Database, Azure SQL Managed Instance |

**Applications cannot use the operator's identity.** The operator only uses it to manage databases, users
and permissions, and never stores its tokens. Users get their own credentials, or log in with the identity of
their own pod.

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

3. Make that identity the Microsoft Entra admin of the server. If users have passwords, the server must
   accept these as well as Entra ID.

   - **On Azure Database for MySQL, use a group.** Microsoft only documents users and groups as admin there.
     Create a group, add the managed identity to it, and make the group the admin. The server also needs a
     user-assigned identity of its own, which Azure asks for.
   - On Azure SQL, a group works too.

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

`username` is the name of the Entra admin, spelled exactly like in Azure: that of the managed identity, or
**that of the group if the admin is a group**. To use another identity for one
server, set `admin.entraID.clientID`. That one needs a federated credential for the ServiceAccount too.

**The host must be a name that Azure gave the server**, such as `*.postgres.database.azure.com`. The operator
sends its token nowhere else, because a token works on every server that trusts the identity.

## Users

With `AWSIAM` or `EntraID`, a user has no password. The application gets a token with the identity of its pod,
and sends it in place of a password. The operator never sees that token.

| `authMethod` | Servers | Set on the `DatabaseUser` |
|---|---|---|
| `AWSIAM` | PostgreSQL, MySQL and MariaDB on Amazon RDS, and Aurora | Nothing |
| `EntraID` | Azure Database for PostgreSQL | `entraID.objectID` |
| `EntraID` | Azure Database for MySQL, [Azure SQL Database](engines/azure-sql-database.md#users-with-an-identity-of-entra-id) | `entraID.clientID` |

Add the method to `authMethods` of the server. The Secret has the usual keys, without a password. `uri` has
none either, and `region` is there on AWS. The operator cannot log in as the pod, so the condition
`Authenticated` stays `Unknown`.

### Users at AWS

The operator can log in with its own identity or with a password. **On PostgreSQL, it must be able to give the
role `rds_iam`:**

```sql
GRANT rds_iam TO external_databases_operator WITH ADMIN OPTION;
```

Since PostgreSQL 16, it cannot do without. This makes the operator a member of `rds_iam`, so it probably has to
log in with `AWSIAM` itself from then on.

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
  namespace: team-a
spec:
  serverRef: {kind: ClusterDatabaseServer, name: rds}
  authMethod: AWSIAM
  grants:
    - databaseRef: {name: shop}
      access: ReadWrite
```

Then allow the role of the pod to log in as that user. The name is in `status.username`:

```json
{
  "Effect": "Allow",
  "Action": "rds-db:connect",
  "Resource": "arn:aws:rds-db:eu-west-3:123456789012:dbuser:db-ABCDEFGHIJKL01234/team-a-shop-api"
}
```

**Always name the user in this policy.** With `dbuser:*/*`, the pod can log in as every user with an identity,
including the operator.

The application gets a token from the AWS SDK or from this command. It is valid for 15 minutes, which only
matters when a connection opens:

```sh
aws rds generate-db-auth-token --hostname "$(cat /credentials/host)" --port "$(cat /credentials/port)" \
  --username "$(cat /credentials/username)" --region "$(cat /credentials/region)"
```

### Users at Azure Database for PostgreSQL and MySQL

**The operator must log in with `EntraID` too**, because Azure only lets an Entra admin create such users.

Give the application a managed identity, with a federated credential for the ServiceAccount of the pod, then name
it in the resource. On PostgreSQL, use the object ID:

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
  namespace: team-a
spec:
  serverRef: {kind: ClusterDatabaseServer, name: azure}
  authMethod: EntraID
  entraID:
    objectID: 00112233-4455-6677-8899-aabbccddeeff
  grants:
    - databaseRef: {name: shop}
      access: ReadWrite
```

On MySQL, use `clientID` instead. Both IDs are in the output of `az identity show`, as `principalId` and
`clientId`. **Check the ID carefully**: whoever has that identity gets the access.

The application logs in as `username` from the Secret, with a token for the scope
`https://ossrdbms-aad.database.windows.net/.default`. MySQL clients have to allow the plugin
`mysql_clear_password`, because the token is sent as it is, over TLS.

### Changing the method

The previous credentials stop working at once, before the application has the new ones. Open sessions continue,
with one exception: **on Azure Database for MySQL, the operator drops the account and creates it again**, when
the method changes to or from `EntraID`, and when the ID changes. This ends its sessions. If the user is the
definer of views, routines, triggers or events, it is blocked, and the status lists what needs another definer.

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

And for a user, `kubectl describe databaseuser <name>`:

| `Ready` reason | Meaning |
|---|---|
| `Available` | The user exists with its permissions. Whether the pod can log in also depends on its identity |
| `InvalidConfiguration` | The ID is missing or of the wrong kind, or the server is not on Amazon RDS |
| `UnsupportedServer` | IAM or Entra authentication is not turned on for the server |
| `OperationFailed` | The server refused a statement. The message says what the operator lacks |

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
- To also try a user with an identity, set `TEST_CLOUD_POSTGRES_AWS_IAM=1`, `TEST_CLOUD_POSTGRES_OBJECT_ID`,
  `TEST_CLOUD_MYSQL_AWS_IAM=1` or `TEST_CLOUD_MYSQL_CLIENT_ID`. With a token of that identity for the user
  `edotest` in `TEST_CLOUD_POSTGRES_USER_TOKEN` or `TEST_CLOUD_MYSQL_USER_TOKEN`, it logs in too.
- For Azure SQL Database, see [its guide](engines/azure-sql-database.md#testing-with-your-own-server).
