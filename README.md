# external-databases-operator

A Kubernetes operator that manages databases, users and permissions on database
servers it does not run, and delivers credentials that pods can mount directly.

> **Status: early development.** The project is scaffolded, but the resources
> have no real fields and the controllers do nothing yet.

## Goals

- One API for PostgreSQL, MySQL, MongoDB, Redis/Valkey and OpenSearch
- mTLS, passwords over verified TLS, and AWS IAM, declared per server and never
  silently downgraded
- One Secret per user, mounted as a normal volume

The full design, including what is out of scope and the delivery order, is in
[docs/design.md](docs/design.md).

## Development

You need Go (the version in [go.mod](go.mod) or later), Docker and make.

```sh
make manifests generate   # regenerate CRDs, RBAC and deepcopy code
make test                 # unit tests against a local API server
make lint                 # golangci-lint
make help                 # every other target
```

## License

[Apache License 2.0](LICENSE)
