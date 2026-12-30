# assume-breach-readiness

A read-only scanner that measures how ready a MongoDB Atlas estate is for a breach: if an attacker or a
compromised AI agent got in, how little could they reach, change or take, and how fast could you recover?

It reads Atlas **configuration** through the Atlas Admin API v2 and never connects to a cluster or reads
customer data.

## Safety

- **Read-only:** the only non-GET request is the OAuth token exchange. Any other method raises
  `ReadOnlyViolation` before reaching the network (unit-tested).
- **No secrets in output:** the client secret and access token never appear in snapshots, findings or errors.
- **Personal data redacted by default:** emails and names are replaced with stable per-snapshot hashes
  (`--no-redact` to keep them). Database usernames are kept because the checks need them.
- **Unknown is never a pass:** a resource the credential cannot read is reported as `UNKNOWN`.
- **No dependencies:** Python 3.9+ standard library only.

## Setup

1. Create an Atlas service account:
   - **Project Read Only** on the target project (minimum), or
   - **Project Owner** for full coverage of backup compliance policy, auditing and log export settings
     (the scanner still sends only GET requests).
2. Add your IP to the service account's API access list.
3. Save credentials to `~/.config/assume-breach-readiness/credentials.env` and `chmod 600` it:

   ```
   ATLAS_CLIENT_ID=mdb_sa_id_...
   ATLAS_CLIENT_SECRET=mdb_sa_sk_...
   ATLAS_PROJECT_ID=...          # comma-separated for several projects
   ```

## Usage

```
python3 -m abr collect            # write out/snapshot-<time>.json
python3 -m abr analyze -v         # run checks, write out/findings-<time>.json
```

`collect` and `analyze` are separate on purpose: a customer can collect, review the snapshot, and share only
that file.

## What it checks

46 checks across eight domains:

| Domain | Examples |
|---|---|
| A. Atlas admin access | MFA required, API access list required, Organization Owner count, stale users, owner-level and legacy API keys, service account secret expiry, SSO |
| B. Database access | atlasAdmin and *AnyDatabase roles, stored-password users, cluster scoping, privilege-escalation roles, custom roles |
| C. AI and agent access | agent identity privileges, agent service accounts with Project Owner, AI sample-document passing, agent inventory |
| D. Network exposure | 0.0.0.0/0, broad CIDRs, access-list hygiene, private connectivity per cloud |
| E. Encryption | customer-managed keys (project and cluster), minimum TLS, server-side JavaScript, Queryable Encryption |
| F. Backup and ransomware | Backup Compliance Policy, backup and PITR enabled, cross-region copies, recent snapshots, restore testing |
| G. Logging and detection | auditing, log export, security alerts, alert routing, log redaction, exfiltration detection |
| H. Guardrails | Resource Policies, dedicated tiers, supported versions, cluster tagging |

Result statuses: `PASS`, `FAIL` (with severity), `UNKNOWN` (not visible), `MANUAL` (confirm in interview),
`N/A`. Checks marked as red flags (MFA off, atlasAdmin app users, open to the internet, over-privileged
agents, deletable backups, auditing off) will force a domain to maturity level 0 in scoring.

## Tests

```
python3 -m unittest discover -s tests
```

## Roadmap

- Milestone 3: maturity scoring per domain, Markdown and HTML reports, 30/60/90-day plan
- Milestone 4: validation against a sandbox with planted misconfigurations
- Milestone 5: packaging and customer-facing permission guide
