"""Domain A: Atlas admin access (control plane)."""
from .base import FAIL, MANUAL, PASS, UNKNOWN, Result, cap, check, unknown

MAX_ORG_OWNERS = 3
STALE_DAYS = 90


@check("A1", "A", "MFA required for all Atlas users", "critical",
       why="AI-generated phishing and credential stuffing make passwords alone trivial to defeat; "
           "an Atlas UI login without MFA can lead to a full organization takeover.",
       fix="Organization Settings > Require Multi-Factor Authentication = On (or enforce MFA through your SSO IdP).",
       auto_critical=True)
def mfa_required(ctx):
    res = ctx.org("settings")
    if not res.ok:
        yield unknown("org", res, "organization settings")
        return
    if res.obj.get("multiFactorAuthRequired"):
        yield Result(PASS, "org", "Organization requires MFA for all users.")
    else:
        yield Result(FAIL, "org", "Organization does not require MFA (multiFactorAuthRequired=false).",
                     ["If SSO is enforced through federation with MFA at the IdP, verify that in interview; "
                      "users outside the federated domain still bypass it."])


@check("A2", "A", "Admin API access restricted by IP access list", "high",
       why="Leaked API keys and service-account secrets are a top initial-access vector; agents and CI "
           "pipelines spread credentials into logs and prompts. An API access list makes a stolen key useless "
           "from an attacker's network.",
       fix="Organization Settings > Require IP Access List for the Atlas Administration API = On, and add "
           "access lists to every API key and service account.")
def api_access_list_required(ctx):
    res = ctx.org("settings")
    if not res.ok:
        yield unknown("org", res, "organization settings")
        return
    if res.obj.get("apiAccessListRequired"):
        yield Result(PASS, "org", "Admin API requests require an IP access list.")
    else:
        yield Result(FAIL, "org", "Admin API calls are accepted from any IP (apiAccessListRequired=false).")


@check("A3", "A", "Organization Owner role tightly held", "high",
       why="Every Organization Owner can delete clusters, disable controls and mint credentials; each one is a "
           "high-value phishing target.",
       fix=f"Reduce Organization Owners to {MAX_ORG_OWNERS} or fewer named people; use Project Owner or narrower "
           "roles for day-to-day work, and review quarterly.")
def org_owners(ctx):
    res = ctx.org("users")
    if not res.ok:
        yield unknown("org", res, "organization users")
        return
    owners = [u for u in res.items if any(r.get("roleName") == "ORG_OWNER" for r in u.get("roles", []))]
    total = len(res.items)
    if len(owners) <= MAX_ORG_OWNERS:
        yield Result(PASS, "org", f"{len(owners)} Organization Owner(s) among {total} users.")
    else:
        yield Result(FAIL, "org", f"{len(owners)} Organization Owners among {total} users (target <= {MAX_ORG_OWNERS}).",
                     severity="critical" if len(owners) > 10 else None)


@check("A4", "A", "No stale Atlas user accounts", "medium",
       why="Dormant accounts are not watched by their owners, so takeover goes unnoticed.",
       fix=f"Remove users with no login in {STALE_DAYS} days; drive joiner/mover/leaver through SSO and SCIM-style "
           "provisioning.")
def stale_users(ctx):
    res = ctx.org("users")
    if not res.ok:
        yield unknown("org", res, "organization users")
        return
    stale, never = 0, 0
    for u in res.items:
        days = ctx.days_since(u.get("lastAuth"))
        if days is None:
            never += 1
        elif days > STALE_DAYS:
            stale += 1
    total = len(res.items)
    if stale + never == 0:
        yield Result(PASS, "org", f"All {total} users logged in within {STALE_DAYS} days.")
    else:
        pct = round(100 * (stale + never) / max(total, 1))
        yield Result(FAIL, "org", f"{stale + never} of {total} users ({pct}%) are stale: {stale} with no login in "
                                  f"{STALE_DAYS}+ days, {never} with no recorded login.",
                     severity="high" if pct >= 25 else None)


@check("A5", "A", "Programmatic API keys do not hold Organization Owner", "high",
       why="An org-owner API key is a non-MFA, long-lived credential with full control; if it ends up in a repo, "
           "CI log or AI prompt, the whole organization is exposed.",
       fix="Replace Organization Owner API keys with service accounts scoped to the projects they manage, with "
           "IP access lists and secret expiry.")
def org_owner_api_keys(ctx):
    res = ctx.org("apiKeys")
    if not res.ok:
        yield unknown("org", res, "organization API keys")
        return
    owners = [k for k in res.items if any(r.get("roleName") == "ORG_OWNER" for r in k.get("roles", []))]
    if not owners:
        yield Result(PASS, "org", "No API key holds Organization Owner.")
    else:
        yield Result(FAIL, "org", f"{len(owners)} API key(s) hold Organization Owner.",
                     cap([f"{k.get('publicKey')} ({(k.get('desc') or 'no description')[:60]})" for k in owners]),
                     severity="critical" if len(owners) > 3 else None)


@check("A6", "A", "Legacy API keys replaced by service accounts", "medium",
       why="Programmatic API keys use digest auth and never expire; service accounts issue short-lived OAuth "
           "tokens with secrets that expire, which shrinks the window for a stolen credential.",
       fix="Inventory API keys, migrate automation to service accounts, delete unused keys.")
def legacy_api_keys(ctx):
    res = ctx.org("apiKeys")
    if not res.ok:
        yield unknown("org", res, "organization API keys")
        return
    keys = res.items
    if not keys:
        yield Result(PASS, "org", "No programmatic API keys exist.")
        return
    owner_proj = sum(1 for k in keys if any(r.get("roleName") == "GROUP_OWNER" for r in k.get("roles", [])))
    undocumented = sum(1 for k in keys if not (k.get("desc") or "").strip())
    yield Result(FAIL, "org", f"{len(keys)} legacy API keys exist ({owner_proj} with Project Owner on at least one "
                              f"project, {undocumented} without a description).",
                 ["API keys have no expiry; last-used dates are not exposed in this listing, so review usage in the "
                  "Atlas UI before deleting."],
                 severity="high" if len(keys) > 50 else None)


@check("A7", "A", "Service account secrets expire and are in use", "medium",
       why="Long-lived or unused secrets are standing credentials an attacker can harvest without being noticed.",
       fix="Set secret expiry to 90 days or less, rotate before expiry, and delete secrets unused for 90 days.")
def service_account_secrets(ctx):
    for p in ctx.projects:
        res = p.res("serviceAccounts")
        if not res.ok:
            yield unknown(p.scope, res, "project service accounts")
            continue
        long_lived, unused, owners, total = [], [], [], 0
        for sa in res.items:
            if "GROUP_OWNER" in (sa.get("roles") or []):
                owners.append(sa.get("name") or sa.get("clientId"))
            for sec in sa.get("secrets", []):
                total += 1
                life = None
                created, expires = sec.get("createdAt"), sec.get("expiresAt")
                if created and expires:
                    life = (ctx.days_since(created) or 0) - (ctx.days_since(expires) or 0)
                label = f"{sa.get('name') or sa.get('clientId')}"
                if life is not None and life > 365:
                    long_lived.append(f"{label}: secret lifetime {int(life)} days")
                last = ctx.days_since(sec.get("lastUsedAt"))
                if last is None or last > 90:
                    unused.append(f"{label}: " + ("never used" if last is None else f"unused {int(last)} days"))
        if total == 0:
            yield Result(PASS, p.scope, "No service account secrets in this project.")
            continue
        problems = long_lived + unused
        ev = cap(problems)
        if owners:
            ev.append(f"{len(owners)} service account(s) hold Project Owner: {', '.join(owners[:5])}")
        if problems:
            yield Result(FAIL, p.scope, f"{len(long_lived)} long-lived and {len(unused)} unused secret(s) "
                                        f"across {len(res.items)} service account(s).", ev)
        else:
            yield Result(PASS, p.scope, f"All {total} service account secrets are short-lived and in use.", ev)


@check("A8", "A", "Single sign-on (federated authentication) enforced", "high",
       why="Central identity gives one place to enforce MFA, conditional access and fast offboarding when "
           "credentials are compromised.",
       fix="Configure Federated Authentication with your IdP, verify your domains, and map IdP groups to Atlas roles.")
def federation(ctx):
    res = ctx.org("federationSettings")
    if not res.ok:
        yield Result(UNKNOWN, "org", f"Federation settings not readable: {res.why_unavailable()}. "
                                     "Organization Owner is required to read them; confirm SSO in interview.")
        return
    if res.obj.get("id"):
        yield Result(PASS, "org", "Organization is linked to a federation (SSO) configuration.",
                     ["Confirm that domain restriction is on, so non-SSO logins are blocked."])
    else:
        yield Result(FAIL, "org", "No federated authentication configured.")


@check("A9", "A", "Security contact configured", "low",
       why="MongoDB uses the security contact to reach you quickly about incidents affecting your organization.",
       fix="Organization Settings > Security Contact: use a monitored team address, not an individual.")
def security_contact(ctx):
    res = ctx.org("settings")
    if not res.ok:
        yield unknown("org", res, "organization settings")
        return
    if (res.obj.get("securityContact") or "").strip():
        yield Result(PASS, "org", "A security contact is set.")
    else:
        yield Result(FAIL, "org", "No security contact is set.")


@check("A10", "A", "No pending invitations", "low",
       why="Unaccepted invitations can be claimed by whoever controls the invited mailbox.",
       fix="Revoke invitations older than 7 days.")
def invites(ctx):
    for p in ctx.projects:
        res = p.res("invites")
        if not res.ok:
            yield unknown(p.scope, res, "project invitations")
        elif res.items:
            yield Result(FAIL, p.scope, f"{len(res.items)} pending project invitation(s).")
        else:
            yield Result(PASS, p.scope, "No pending project invitations.")
