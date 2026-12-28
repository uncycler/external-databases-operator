# Preparing a PostgreSQL server

## Admin account

The operator does not need a superuser. Create a role that can manage roles and
databases:

```sql
CREATE ROLE external_databases_operator LOGIN CREATEROLE CREATEDB PASSWORD '...';
```

Store the password under the key `password` in a Secret, in the namespace of the
`DatabaseServer`, or in the operator's namespace for a `ClusterDatabaseServer`.

To use a client certificate instead, leave out the password and store `tls.crt`
and `tls.key`. The certificate's common name must be the role name.

## Server configuration

Turn on TLS in `postgresql.conf`. `ssl_ca_file` is only needed for client
certificates, and holds the CA that signs them:

```ini
ssl = on
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
ssl_ca_file = 'client-ca.crt'
```

Then accept only TLS connections in `pg_hba.conf`. The first matching line wins,
so this example lets one role log in with a certificate and all others with a
password:

```
# TYPE   DATABASE  USER                         ADDRESS  METHOD
hostssl  all       external_databases_operator  all      cert
hostssl  all       all                          all      scram-sha-256
```

The server's certificate must be valid for the host name in the resource. If a
private CA signed it, reference that CA in `spec.tls.caRef`.

## Checking the result

```sh
kubectl describe databaseserver <name>
```

| `Ready` reason | Meaning |
|---|---|
| `Available` | The server can be managed |
| `InvalidConfiguration` | A referenced Secret or ConfigMap is missing or incomplete |
| `ConnectionFailed` | The server is unreachable, or its certificate could not be verified |
| `AuthenticationFailed` | The server refused the credentials |
| `InsufficientPrivileges` | The admin role lacks `CREATEROLE` or `CREATEDB` |
| `EngineDisabled` | The operator runs without this engine |

A failed check is repeated every minute, so a fix shows up without changing the
resource.
