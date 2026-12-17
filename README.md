# multimate-core

Control plane of **M-Ultimate Eye of God**: REST API, gRPC enrollment (server TLS) and agent
services (mutual TLS), internal PKI, RBAC, hash-chained audit, inventory and telemetry storage.

| Path | Licence | Content |
|---|---|---|
| `server/` | AGPL-3.0-or-later | `multimate-server` binary, PostgreSQL migrations |
| `crates/multimate-pki` | Apache-2.0 | Internal CA: CN forced to the server-assigned id, short-lived certs |
| `crates/multimate-audit` | Apache-2.0 | Audit hash chain and its verification |

Depends on [`multimate-contracts`](https://github.com/M-ultimate/multimate-contracts) (git dependency, pinned by tag at release).
Never depends on private repositories.

```bash
make check                                     # fmt, clippy, tests
MULTIMATE_DATABASE_URL=postgres://… cargo run -p multimate-server -- bootstrap-owner --username admin
MULTIMATE_DATABASE_URL=postgres://… cargo run -p multimate-server -- serve
docker build -t multimate-server .             # image used by multimate-deployment
```

Listeners: REST `127.0.0.1:8080`, enrollment `:8444` (TLS), agents/collectors `:8445` (mTLS).
See [multimate-docs](https://github.com/M-ultimate/multimate-docs) for the specification and status.
