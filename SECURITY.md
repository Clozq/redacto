# Security policy

redacto sits between your data and your logs, so a bug that lets PII through is a security bug.

## Reporting

Please report privately through GitHub: open the
[Security tab](https://github.com/Clozq/redacto/security/advisories/new) of this repository and choose
"Report a vulnerability". Do not open a public issue for it.

Include the redacto version, how you call it, and an input that shows the problem. Use made-up values
only, such as `example.com` addresses, 555-01xx phone numbers and test card numbers; never send real
personal data.

We aim to answer within 7 days and to ship a fix for a confirmed leak as a patch release.

## Supported versions

Only the latest release gets security fixes while redacto is below 1.0.

## Scope

In scope: detected values that come out unredacted, pseudonym keys or vault contents that reach logs,
errors or reprs, and request or response bodies that the FastAPI or Django middleware passes through
unredacted. The limits listed in the "Limits" sections of [docs/integrations](docs/integrations) are
documented behaviour, not vulnerabilities.
