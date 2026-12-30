"""Domain B: database access (data plane)."""
from .base import FAIL, PASS, Result, cap, check, unknown

ADMIN_ROLES = {"atlasAdmin", "root", "__system"}
BROAD_ROLES = {"readWriteAnyDatabase", "dbAdminAnyDatabase", "userAdminAnyDatabase", "clusterManager",
               "clusterAdmin", "backup", "restore", "enableSharding"}
PRIVESC_ROLES = {"userAdmin", "userAdminAnyDatabase", "dbOwner"}


def auth_method(u):
    if u.get("awsIAMType", "NONE") != "NONE":
        return "aws-iam"
    if u.get("x509Type", "NONE") != "NONE":
        return "x509"
    if u.get("oidcAuthType", "NONE") != "NONE":
        return "oidc"
    if u.get("ldapAuthType", "NONE") != "NONE":
        return "ldap"
    return "password"


def role_names(u):
    return {r.get("roleName") for r in u.get("roles", [])}


def db_users(p):
    return p.res("databaseUsers")


@check("B1", "B", "No application users with atlasAdmin", "critical",
       why="atlasAdmin grants full read, write and user administration on every database in the project. One "
           "stolen connection string, or one prompt-injected agent, becomes total data loss or exfiltration.",
       fix="Give each application a custom or built-in role scoped to its own databases and collections; keep "
           "atlasAdmin for break-glass identities only, ideally temporary users.",
       auto_critical=True)
def atlas_admin_users(ctx):
    for p in ctx.projects:
        res = db_users(p)
        if not res.ok:
            yield unknown(p.scope, res, "database users")
            continue
        admins = [u for u in res.items if role_names(u) & ADMIN_ROLES]
        # The recommended break-glass pattern: no stored password, and expiring within 7 days.
        break_glass = [u for u in admins if auth_method(u) != "password"
                       and u.get("deleteAfterDate") and -(ctx.days_since(u["deleteAfterDate"]) or -999) <= 7]
        standing = [u for u in admins if u not in break_glass]
        bg_ev = [f"{u['username']}: break-glass ({auth_method(u)}, expires {u['deleteAfterDate'][:10]})"
                 for u in break_glass]
        if standing:
            yield Result(FAIL, p.scope, f"{len(standing)} database user(s) hold standing atlasAdmin.",
                         cap([f"{u['username']} ({auth_method(u)}"
                              f"{', expires ' + u['deleteAfterDate'][:10] if u.get('deleteAfterDate') else ', permanent'})"
                              for u in standing]) + bg_ev)
        elif break_glass:
            yield Result(PASS, p.scope, "atlasAdmin is held only by short-lived, passwordless break-glass users.",
                         bg_ev)
        else:
            yield Result(PASS, p.scope, "No database user holds atlasAdmin.")


@check("B2", "B", "No cluster-wide (*AnyDatabase) roles for workloads", "high",
       why="Roles such as readWriteAnyDatabase let one compromised identity read or overwrite every database, "
           "including ones it has no business purpose for.",
       fix="Replace *AnyDatabase and cluster-administration roles with per-database roles or custom roles.")
def broad_roles(ctx):
    for p in ctx.projects:
        res = db_users(p)
        if not res.ok:
            yield unknown(p.scope, res, "database users")
            continue
        hits = [f"{u['username']}: {', '.join(sorted(role_names(u) & BROAD_ROLES))}"
                for u in res.items if role_names(u) & BROAD_ROLES and not role_names(u) & ADMIN_ROLES]
        if hits:
            yield Result(FAIL, p.scope, f"{len(hits)} database user(s) hold cluster-wide roles.", cap(hits))
        else:
            yield Result(PASS, p.scope, "No non-admin user holds cluster-wide roles.")


@check("B3", "B", "Database users avoid stored passwords", "medium",
       why="Static passwords live in connection strings, config files and environment variables, exactly where "
           "AI coding assistants and leaked repositories expose them. Workload identity federation, AWS IAM and "
           "X.509 remove the long-lived secret.",
       fix="Move workloads to Workload Identity Federation (OIDC), AWS IAM roles or X.509; keep password users for "
           "legacy clients only, and rotate them.")
def password_users(ctx):
    for p in ctx.projects:
        res = db_users(p)
        if not res.ok:
            yield unknown(p.scope, res, "database users")
            continue
        users = res.items
        if not users:
            yield Result(PASS, p.scope, "No database users.")
            continue
        pw = [u for u in users if auth_method(u) == "password"]
        risky = [u["username"] for u in pw if role_names(u) & (ADMIN_ROLES | BROAD_ROLES)]
        if not pw:
            yield Result(PASS, p.scope, f"All {len(users)} database users use federated or certificate auth.")
            continue
        ev = [f"password users with admin or cluster-wide roles: {', '.join(risky)}"] if risky else []
        yield Result(FAIL, p.scope, f"{len(pw)} of {len(users)} database users authenticate with a stored password.",
                     ev, severity="high" if risky else None)


@check("B4", "B", "Database users scoped to specific clusters", "medium",
       why="An unscoped user is valid on every cluster in the project, so a credential issued for a dev or "
           "analytics cluster also opens production.",
       fix="Set each user's scope (Database Access > Restrict Access to Specific Clusters) to the clusters it needs.")
def unscoped_users(ctx):
    for p in ctx.projects:
        res = db_users(p)
        if not res.ok:
            yield unknown(p.scope, res, "database users")
            continue
        if len(p.clusters) <= 1:
            yield Result(PASS, p.scope, "Project has at most one cluster; cluster scoping is not needed.")
            continue
        unscoped = [u["username"] for u in res.items if not u.get("scopes")]
        if unscoped:
            yield Result(FAIL, p.scope, f"{len(unscoped)} of {len(res.items)} database users can reach all "
                                        f"{len(p.clusters)} clusters.", cap(unscoped))
        else:
            yield Result(PASS, p.scope, "Every database user is scoped to specific clusters.")


@check("B5", "B", "No privilege-escalation roles on workloads", "high",
       why="userAdmin and dbOwner can create users and grant roles, so an attacker can make their own persistent "
           "backdoor account.",
       fix="Remove user-administration roles from application identities; manage users only through Atlas "
           "(Terraform or the Admin API).")
def privesc_roles(ctx):
    for p in ctx.projects:
        res = db_users(p)
        if not res.ok:
            yield unknown(p.scope, res, "database users")
            continue
        hits = [f"{u['username']}: {', '.join(sorted(role_names(u) & PRIVESC_ROLES))}"
                for u in res.items if role_names(u) & PRIVESC_ROLES]
        if hits:
            yield Result(FAIL, p.scope, f"{len(hits)} user(s) can administer other users.", cap(hits))
        else:
            yield Result(PASS, p.scope, "No database user holds user-administration roles.")


@check("B6", "B", "Least privilege through custom roles", "low",
       why="Built-in roles grant whole-database access; custom roles can limit an identity to the collections "
           "and actions it needs, which bounds the blast radius of any one credential.",
       fix="Define custom roles per workload (for example, find on orders and insert on audit only).")
def custom_roles(ctx):
    for p in ctx.projects:
        res = p.res("customDBRoles")
        if not res.ok:
            yield unknown(p.scope, res, "custom database roles")
            continue
        if res.items:
            yield Result(PASS, p.scope, f"{len(res.items)} custom role(s) defined.")
        else:
            yield Result(FAIL, p.scope, "No custom roles defined; all access uses built-in database-wide roles.")
