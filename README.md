<div align="center">

<img src=".github/assets/banner.svg" alt="M-Ultimate Eye of God — CORE" width="100%">

<img alt="status v0.1-dev" src="https://img.shields.io/badge/status-v0.1--dev-00ff9c?style=for-the-badge&labelColor=0a0e14"> <img alt="licence AGPL--3.0_|_Apache--2.0" src="https://img.shields.io/badge/licence-AGPL--3.0_%7C_Apache--2.0-5fafff?style=for-the-badge&labelColor=0a0e14"> <img alt="lang Rust" src="https://img.shields.io/badge/lang-Rust-30363d?style=for-the-badge&labelColor=0a0e14&logo=rust&logoColor=white"> <a href="https://github.com/M-ultimate/multimate-core/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/M-ultimate/multimate-core/ci.yml?branch=main&style=for-the-badge&labelColor=0a0e14&label=ci"></a>

**`multimate-core`** · Control plane: PKI, mTLS, RBAC, hash-chained audit

</div>

---

```console
┌──(root㉿eog)-[~/multimate-core]
└─# multimate-server serve
[*] loaded internal CA  fp=8e58b831…0d4228
[+] REST API listening      127.0.0.1:8080
[+] gRPC enrollment (TLS)   0.0.0.0:8444
[+] gRPC agents (mTLS)      0.0.0.0:8445
[+] audit chain valid: 8 entries
```

## ⟦ about ⟧

The server every agent and collector talks to. It issues short-lived certificates, checks every request against RBAC, and writes every state change to an append-only, hash-chained audit log.

## ⟦ features ⟧

| | |
|---|---|
| **`PKI`** | Internal CA; certificate CN forced to the server-assigned id; 30-day certs |
| **`Enrollment`** | One-time tokens (hash stored), CA pinning, refusals audited |
| **`mTLS`** | Identity from the client certificate only; revoked serials refused on the next call |
| **`RBAC`** | 7 roles, `domain.verb` permissions, argon2id passwords, 8 h sessions |
| **`Audit`** | `hash = SHA-256(prev ‖ entry)`; UPDATE/DELETE blocked by trigger; `verify-audit` |
| **`Storage`** | PostgreSQL 16, TimescaleDB hypertables when available |

## ⟦ install ⟧

```bash
git clone https://github.com/M-ultimate/multimate-core && cd multimate-core
cargo build --release -p multimate-server
```

## ⟦ usage ⟧

**[+]** Create the first owner

```bash
MULTIMATE_BOOTSTRAP_PASSWORD=… multimate-server bootstrap-owner --username admin
```

**[+]** Run the server

```bash
MULTIMATE_DATABASE_URL=postgres://… multimate-server serve
```

**[+]** Verify the audit chain

```bash
multimate-server verify-audit
```

**[+]** Build the image

```bash
docker build -t multimate-server .
```

## ⟦ layout ⟧

```text
server/            multimate-server (AGPL-3.0)
server/migrations/ PostgreSQL schema
crates/multimate-pki     internal CA (Apache-2.0)
crates/multimate-audit   hash chain (Apache-2.0)
```

> [!NOTE]
> Depends on multimate-contracts only. Never depends on a private repository.

## ⟦ ecosystem ⟧

| repo | role | |
|---|---|---|
| 🟢 [`multimate-contracts`](https://github.com/M-ultimate/multimate-contracts) | Single source of truth for every interface |  |
| 🟢 [`multimate-core`](https://github.com/M-ultimate/multimate-core) | Control plane: PKI, mTLS, RBAC, hash-chained audit |  ◀ you are here |
| 🟢 [`multimate-agent`](https://github.com/M-ultimate/multimate-agent) | Zero-shell Linux agent over mutual TLS |  |
| 🟢 [`multimate-collector`](https://github.com/M-ultimate/multimate-collector) | Agentless SNMPv3, Syslog and LLDP collection |  |
| 🟢 [`multimate-console`](https://github.com/M-ultimate/multimate-console) | Web command center |  |
| 🟢 [`multimate-cli`](https://github.com/M-ultimate/multimate-cli) | Command line for operators |  |
| 🟢 [`multimate-plugin-sdk`](https://github.com/M-ultimate/multimate-plugin-sdk) | Build, sign and verify plugins |  |
| 🟢 [`multimate-plugins-community`](https://github.com/M-ultimate/multimate-plugins-community) | Community plugins and examples |  |
| 🟢 [`multimate-docs`](https://github.com/M-ultimate/multimate-docs) | Specification, decisions, diagrams |  |
| 🟢 [`multimate-deployment`](https://github.com/M-ultimate/multimate-deployment) | Install, lab and end-to-end test |  |

## ⟦ responsible use ⟧

> [!WARNING]
> M-Ultimate Eye of God is a **governance and administration platform for infrastructure you own or are explicitly authorised to manage**. Discovery only targets declared ranges, every action is authenticated, approved and recorded in a hash-chained audit log. Using it against systems without authorisation is illegal and outside the scope of this project.

## ⟦ contribute ⟧

```text
[1] read CONTRIBUTING.md        [2] make check must pass
[3] sign the CLA (bot asks)    [4] security issues → SECURITY.md, never public issues
```

<div align="center">

<sub><code>M-ULTIMATE // EYE OF GOD</code> · AGPL-3.0 | Apache-2.0 · <a href="https://github.com/M-ultimate">github.com/M-ultimate</a></sub>

</div>
