# Security

Receipt Pool is pre-release. No outside auditor has reviewed it, no format is frozen, and the contracts are for test
chains only. Do not use it for real tickets yet.

## Reporting a problem

Report anything that could let someone in without a ticket, take or block someone's ticket, or link a ticket to a
person or an event **privately**, through GitHub: the repository's **Security** tab, then **Report a vulnerability**.
Please do not open a public issue for it. For anything else, an issue is welcome.

Useful in a report: the version (commit), what you did, what happened, and what the specification says should have.

## What is in scope

`SPEC.md`, `src/`, `contracts/`, `poster/` and `py/`. Known limits are written down in the spec: §12 says who learns
what, and what stays visible.
