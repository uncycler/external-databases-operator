# Preparing a Redis or Valkey server

Redis and Valkey share this guide, but are two engines: set `spec.engine` to `Redis` or
`Valkey`. The operator reports a server that runs the other one.

Tested versions: Redis 7.4, 8.2, 8.8, 8.10 and 8.12, Valkey 7.2, 8.0, 8.1, 9.0, 9.1 and 9.2.
**Client certificates need Redis 8.6 or Valkey 9.0.** Users of older versions need passwords.

## Server configuration

```
port 0
tls-port 6379
tls-cert-file /etc/redis/tls/server.crt
tls-key-file /etc/redis/tls/server.key
tls-ca-cert-file /etc/redis/tls/client-ca.crt
tls-auth-clients optional
aclfile /var/lib/redis/users.acl
```

- `port 0` turns off connections without TLS.
- With `tls-auth-clients optional`, clients with a password do not also need a certificate,
  which the default setting asks of everyone.
- **Use an ACL file.** Without one, a restart removes all users. They work again after the
  next check, within 10 minutes by default. The status shows the condition
  `UsersLostOnRestart` until you add one. The file must exist, and the server must be able to
  replace it.

The server's certificate must be valid for the host name in the resource. If a private CA
signed it, reference that CA in `spec.tls.caRef`.

## Users in the ACL file

```
user default off
user external_databases_operator on >your-password +acl +info +config|get
```

**Turn off the user `default`.** On a new server, it has all permissions and no password, so
anyone who can reach the server controls it. If applications still use it, give it a
password. As long as it is open:

- the server has the condition `Insecure`, with the reason `OpenDefaultUser`
- the operator refuses to manage the server if `authMethods` has `MTLS`. The server treats a
  client with an unknown certificate as `default`, so blocking a user would give it more
  access.

`+config|get` is only used to find out if there is an ACL file. **The operator's account can
give itself any permission.** Protect its Secret accordingly.

Store the password under the key `password` in a Secret, in the namespace of the
`DatabaseServer`, or in the operator's namespace for a `ClusterDatabaseServer`. To use a
client certificate instead, leave out the password, and store `tls.crt` and `tls.key`. The
certificate's common name must be the user name.

## Replicas and clusters

Every node has its own users. List them all, including replicas:

```yaml
spec:
  engine: Redis
  endpoints:
    - host: redis-0.example.com
    - host: redis-1.example.com
    - host: redis-2.example.com
```

The operator applies every change to each node. If one is down, the others are still updated,
and the status names the one that is missing.

## Client certificates for users

Users authenticate with certificates when `MTLS` is in the server's `authMethods`.

1. Fetch the CA certificate of the operator, and add it to the file in `tls-ca-cert-file`:

   ```sh
   kubectl get configmap external-databases-operator-client-ca \
     -n external-databases-operator-system -o jsonpath='{.data.ca\.crt}' > client-ca.crt
   ```

2. Let the server take the user name from the certificate, then restart it:

   ```
   tls-auth-clients-user CN
   ```

Anyone with a certificate from a CA in this file can log in under the name it contains. If
servers use certificates among themselves, their CA is in the same file: make sure it does
not issue certificates with the names of users.

A user with a certificate has no password. The operator logs in as each user and checks
which one the server chose, because a server without this setting reports no error.

## Permissions

```yaml
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: shop-api
spec:
  serverRef:
    name: redis
  redis:
    access: ReadWrite
    keys: ["shop:*"]
    channels: ["shop:*"]
    commands: ["-@scripting", "+info"]
```

| Access | Allows |
|---|---|
| `ReadOnly` | Reading keys and subscribing to channels |
| `ReadWrite` | The same, plus changing keys, publishing and running scripts |
| `Owner` | Every other command, except those that Redis marks as dangerous. `KEYS`, `SORT`, `RESTORE` and `INFO` are allowed |

- `keys` is required. Use `*` for all keys. Other keys cannot be read or changed, but
  **commands such as `SCAN` still show their names**.
- `channels` gives access to pub/sub channels. There is none by default.
- `commands` refines the preset, and is applied in order. Commands that administer the
  server, such as `CONFIG`, `ACL` and `SHUTDOWN`, are removed at the end, even if you add them.
  `ReadOnly` never allows changing a key, whatever you add.
- Functions, loaded with `FUNCTION LOAD`, are shared by the whole server. An `Owner` can
  replace those of others.

**The permissions are exactly those of the resource.** The operator reverts manual changes.
There are no `Database` resources for these engines, and `spec.grants` does not apply.

The ID of the resource is stored in the user itself, as an extra rule that allows nothing. In
`ACL LIST` it looks like `(~external-databases-operator:owner:... resetchannels -@all)`. **Do
not remove it**: it is how the operator recognises its own users.

## Using the credentials

`uri` starts with `rediss://`, which means TLS. If the Secret has `ca.crt`, `tls.crt` or
`tls.key`, clients need the path of these files as well:

```sh
redis-cli -u "$(cat /credentials/uri)" --cacert /credentials/ca.crt \
  --cert /credentials/tls.crt --key /credentials/tls.key
```

If the server has several endpoints, the Secret also has the key `endpoints`, with all
addresses separated by commas, for clients of clusters.

## Changing the password

```sh
kubectl annotate databaseuser <name> --overwrite \
  external-databases.mautadine.com/rotate-password="$(date +%s)"
```

`spec.passwordRotation.interval` does it on a schedule. The previous password keeps working
for one hour, so pods have time to read the new one.

**If a password leaked, delete the Secret instead.** The operator writes a new one, and the
previous password stops working at once. If a certificate leaked, or to also end the open
sessions, set another `spec.username`.

## Deleting a user

Deleting the resource removes the user and ends its sessions. **Its keys stay.**

| `Ready` reason of a server | Meaning |
|---|---|
| `Available` | The server can be managed |
| `UnsupportedServer` | It runs the other product, is too old, or `default` is open while `MTLS` is allowed |
| `InsufficientPrivileges` | The operator's account may not run the commands in the message |
| `ConnectionFailed` | A node is unreachable, or its certificate could not be verified |
| `AuthenticationFailed` | A node refused the credentials, or ignored the certificate |

The [PostgreSQL guide](postgresql.md#checking-the-result) lists the reasons that are the same
for all engines.
