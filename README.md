<div align="center">

<img src=".github/assets/banner.svg" alt="M-Ultimate Eye of God — CORE" width="100%">

<img alt="status: v0.1-dev" src="https://img.shields.io/badge/status-v0.1--dev-00ff9c?style=for-the-badge&labelColor=0a0e14"> <img alt="licence: AGPL-3.0 | Apache-2.0" src="https://img.shields.io/badge/licence-AGPL--3.0_%7C_Apache--2.0-5fafff?style=for-the-badge&labelColor=0a0e14"> <img alt="lang: Rust" src="https://img.shields.io/badge/lang-Rust-30363d?style=for-the-badge&labelColor=0a0e14&logo=rust&logoColor=white"> <a href="https://github.com/M-ultimate/multimate-core/actions"><img alt="ci" src="https://img.shields.io/github/actions/workflow/status/M-ultimate/multimate-core/ci.yml?branch=main&style=for-the-badge&labelColor=0a0e14&label=ci"></a>

</div>

# multimate-core

multimate-server is the control plane of M-Ultimate Eye of God. It issues short-lived client certificates from an internal CA, enrolls agents with one-time tokens, authenticates them by mutual TLS, checks every REST call against RBAC and writes every state change to an append-only, hash-chained audit log stored in PostgreSQL.

- [Homepage](https://github.com/M-ultimate) | [Source Code Repository](https://github.com/M-ultimate/multimate-core) | [Documentation](https://github.com/M-ultimate/multimate-docs) | [Issues](https://github.com/M-ultimate/multimate-core/issues) | [Edit this page](https://github.com/M-ultimate/multimate-docs/blob/main/tools/readme_kit.py)

## Packages & Binaries

- [multimate-server](#multimate-server)
  - [multimate-server](#multimate-server-1)
- [multimate-pki](#multimate-pki)
- [multimate-audit](#multimate-audit)

---

## multimate-server

Control plane: REST API, gRPC enrollment (TLS) and agent services (mTLS).

**Installed size:** `7.83 MB`  
**How to install:**

```bash
cargo install --locked --git https://github.com/M-ultimate/multimate-core multimate-server
```

<details>
<summary><b>Dependencies:</b></summary>

- libc6
- libgcc-s1
- postgresql-16 (server, may be remote)
- timescaledb (optional)

</details>

### multimate-server

M-Ultimate Control Plane

```console
root@kali:~# multimate-server -h
M-Ultimate Control Plane

Usage: multimate-server [OPTIONS] --database-url <DATABASE_URL> <COMMAND>

Commands:
  serve            Run the server
  bootstrap-owner  Create the first owner account. Refuses if any user exists
  verify-audit     Recompute the audit hash chain and print the head hash
  help             Print this message or the help of the given subcommand(s)

Options:
      --database-url <DATABASE_URL>  PostgreSQL URL [env: MULTIMATE_DATABASE_URL=]
      --data-dir <DATA_DIR>          Directory for the CA, server certificate and config blobs [env: MULTIMATE_DATA_DIR=] [default: /var/lib/multimate]
      --org <ORG>                    Organization name used for the internal CA and the first tenant [env: MULTIMATE_ORG=] [default: Default]
  -h, --help                         Print help
  -V, --version                      Print version
```

```console
root@kali:~# multimate-server serve -h
Run the server

Usage: multimate-server --database-url <DATABASE_URL> serve [OPTIONS]

Options:
      --rest-addr <REST_ADDR>        [env: MULTIMATE_REST_ADDR=] [default: 127.0.0.1:8080]
      --enroll-addr <ENROLL_ADDR>    [env: MULTIMATE_ENROLL_ADDR=] [default: 0.0.0.0:8444]
      --agent-addr <AGENT_ADDR>      [env: MULTIMATE_AGENT_ADDR=] [default: 0.0.0.0:8445]
      --server-names <SERVER_NAMES>  DNS names and IPs written into the server certificate [env: MULTIMATE_SERVER_NAMES=] [default: localhost,127.0.0.1]
  -h, --help                         Print help
```

```console
root@kali:~# multimate-server bootstrap-owner -h
Create the first owner account. Refuses if any user exists

Usage: multimate-server --database-url <DATABASE_URL> bootstrap-owner --username <USERNAME> --password <PASSWORD>

Options:
      --username <USERNAME>  
      --password <PASSWORD>  Read from MULTIMATE_BOOTSTRAP_PASSWORD to keep it out of shell history [env: MULTIMATE_BOOTSTRAP_PASSWORD]
  -h, --help                 Print help
```

```console
root@kali:~# multimate-server verify-audit -h
Recompute the audit hash chain and print the head hash

Usage: multimate-server --database-url <DATABASE_URL> verify-audit

Options:
  -h, --help  Print help
```

#### multimate-server Usage Example

```console
root@kali:~# MULTIMATE_BOOTSTRAP_PASSWORD=*************** multimate-server bootstrap-owner --username admin
owner created: 01a28514-f057-73b1-a72a-6c5886790946

root@kali:~# multimate-server verify-audit
{
  "valid": true,
  "checked": 1,
  "first_invalid_seq": null,
  "head_hash": "fec4a2c8a7ed28c0619af55ed0f291154179703632cd988cbefeb0e8ca4a8545",
  "error": null
}
```

---

## multimate-pki

Internal CA: CN forced to the server-assigned id, 30-day client certificates. `LIBRARY`

**Installed size:** `library`  
**How to install:**

```bash
cargo add multimate-pki --git https://github.com/M-ultimate/multimate-core
```

<details>
<summary><b>Dependencies:</b></summary>

- rustc (stable)

</details>

---

## multimate-audit

Audit hash chain: `hash = SHA-256(prev_hash ‖ canonical entry)` and its verification. `LIBRARY`

**Installed size:** `library`  
**How to install:**

```bash
cargo add multimate-audit --git https://github.com/M-ultimate/multimate-core
```

<details>
<summary><b>Dependencies:</b></summary>

- rustc (stable)

</details>

---

## Ecosystem

| | repository | role |
|---|---|---|
| 🟢 | [`multimate-contracts`](https://github.com/M-ultimate/multimate-contracts) | Single source of truth for every interface |
| ◀ | [`multimate-core`](https://github.com/M-ultimate/multimate-core) | Control plane: PKI, mTLS, RBAC, hash-chained audit |
| 🟢 | [`multimate-agent`](https://github.com/M-ultimate/multimate-agent) | Zero-shell Linux agent over mutual TLS |
| 🟢 | [`multimate-collector`](https://github.com/M-ultimate/multimate-collector) | Agentless SNMPv3, Syslog and LLDP collection |
| 🟢 | [`multimate-console`](https://github.com/M-ultimate/multimate-console) | Web command center |
| 🟢 | [`multimate-cli`](https://github.com/M-ultimate/multimate-cli) | Command line for operators |
| 🟢 | [`multimate-plugin-sdk`](https://github.com/M-ultimate/multimate-plugin-sdk) | Build, sign and verify plugins |
| 🟢 | [`multimate-plugins-community`](https://github.com/M-ultimate/multimate-plugins-community) | Community plugins and examples |
| 🟢 | [`multimate-docs`](https://github.com/M-ultimate/multimate-docs) | Specification, decisions, diagrams |
| 🟢 | [`multimate-deployment`](https://github.com/M-ultimate/multimate-deployment) | Install, lab and end-to-end test |

## Responsible use

> [!WARNING]
> M-Ultimate Eye of God is a **governance and administration platform for infrastructure you own or are explicitly authorised to manage**. Discovery only targets declared ranges; every action is authenticated, approved and recorded in a hash-chained audit log. Using it against systems without authorisation is illegal and outside the scope of this project.

## Contributing

```text
[1] read CONTRIBUTING.md        [2] make check must pass
[3] sign the CLA (bot asks)    [4] vulnerabilities → SECURITY.md, never public issues
```

<div align="center"><sub><code>M-ULTIMATE // EYE OF GOD</code> · AGPL-3.0 | Apache-2.0 · <a href="https://github.com/M-ultimate">github.com/M-ultimate</a></sub></div>
