# Security

Report a vulnerability privately through GitHub Security Advisories:

https://github.com/aamacmillan/agent-audit-anchor/security/advisories/new

Do not open a public issue for a security report.

Include the version you tested, a description of the problem, and a way to
reproduce it. Synthetic data is enough. Do not include secrets, credentials,
or personal data in the report.

This package sends 32-byte digests to the OpenTimestamps calendars you
configure. It does not send log records. Do not put secrets in `actor`,
`action`, or `metadata`. Those fields are stored in the log. Store a digest
of a prompt or other sensitive input instead of the input itself.
