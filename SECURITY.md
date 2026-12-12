# Security policy

## Reporting a vulnerability

Do **not** open a public issue for a security problem. Report it privately through
GitHub's [private vulnerability reporting](https://docs.github.com/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository.

Include the affected version, the impact, and a minimal reproduction. We aim to
acknowledge within 3 business days and to publish a fix and advisory once a
coordinated disclosure date is agreed.

## Supported versions

Security fixes land on the latest minor release. Older releases receive fixes only
when the issue is severe and the upgrade path is not practical.

## Scope

StackHull runs with root access to the Docker daemon and therefore has the same
power as root on the host. Reports about the trust boundary are welcome, especially:

- privilege escalation outside the documented model;
- secret exposure in logs, rendered files, the API, or the dashboard;
- path traversal and unsafe archive extraction in app packs and backups;
- authentication or authorization bypass in the panel API;
- command injection through app manifests, hooks, or operator input.

The Docker daemon itself, third-party container images, and the operator's host
configuration are out of scope unless StackHull's handling of them is the cause.
