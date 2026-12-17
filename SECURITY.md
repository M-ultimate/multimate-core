# Security policy

M-Ultimate administers other systems: a vulnerability here can expose a whole network.
Please report vulnerabilities privately through GitHub's "Report a vulnerability" button
on this repository, not in public issues.

We acknowledge reports within 3 working days and publish fixes on the Security release channel.

## Design commitments

- No free-form remote command execution; only predefined, schema-validated, approved actions.
- Agents authenticate with short-lived client certificates; identity comes from the certificate.
- Every state change is written to a hash-chained, append-only audit log.
- Plugins are signed and verified against a trusted publisher key before installation.
- Discovery is limited to targets an administrator declared.
