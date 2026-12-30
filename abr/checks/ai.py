"""Domain C: AI and agent access.

Agents are identified heuristically by name and description. The heuristic only finds identities
that are labelled; the interview checklist covers the rest.
"""
import re

from .base import FAIL, MANUAL, PASS, Result, cap, check, unknown
from .dbaccess import ADMIN_ROLES, BROAD_ROLES, PRIVESC_ROLES, auth_method, role_names

AGENT_RE = re.compile(r"(^|[^a-z])(agent|agentic|mcp|ai|llm|gpt|claude|copilot|bot|langchain|langgraph|rag|"
                      r"assistant|genai|openai|bedrock|vertex)([^a-z]|$)", re.I)
WRITE_ROLES = {"readWrite", "readWriteAnyDatabase", "dbAdmin", "dbAdminAnyDatabase"}


def _agent_db_users(p):
    return [u for u in p.res("databaseUsers").items
            if AGENT_RE.search(u.get("username", "")) or any(AGENT_RE.search(str(l.get("value", "")))
                                                              for l in u.get("labels", []))]


def _agent_service_accounts(p):
    return [sa for sa in p.res("serviceAccounts").items
            if AGENT_RE.search(sa.get("name", "") or "") or AGENT_RE.search(sa.get("description", "") or "")]


@check("C1", "C", "AI agent identities follow least privilege", "high",
       why="Agents act on untrusted input. A prompt-injected agent holding write or admin rights can modify, "
           "delete or bulk-export data, so agent identities must be read-only and narrowly scoped unless writing "
           "is their explicit job.",
       fix="Give each agent its own database user (or OIDC workload identity) with a read-only custom role on "
           "only the collections it needs; run the MongoDB MCP Server in read-only mode.",
       auto_critical=True)
def agent_identities(ctx):
    for p in ctx.projects:
        res = p.res("databaseUsers")
        if not res.ok:
            yield unknown(p.scope, res, "database users")
            continue
        agents = _agent_db_users(p)
        if not agents:
            yield Result(MANUAL, p.scope, "No database user is recognisably an AI agent by name or label.",
                         ["Confirm in interview which identities agents, copilots and MCP servers use. Unlabelled "
                          "agent identities sharing application credentials are a finding in themselves."])
            continue
        bad = []
        for u in agents:
            roles = role_names(u)
            if roles & (ADMIN_ROLES | BROAD_ROLES | PRIVESC_ROLES):
                bad.append(f"{u['username']}: admin or cluster-wide roles {sorted(roles & (ADMIN_ROLES | BROAD_ROLES | PRIVESC_ROLES))}")
            elif roles & WRITE_ROLES:
                bad.append(f"{u['username']}: write roles {sorted(roles & WRITE_ROLES)}; confirm the agent must write")
            elif auth_method(u) == "password" and not u.get("deleteAfterDate"):
                bad.append(f"{u['username']}: permanent password credential")
        if bad:
            sev = "critical" if any("admin" in b for b in bad) else None
            yield Result(FAIL, p.scope, f"{len(bad)} of {len(agents)} agent identities are over-privileged or use "
                                        "permanent passwords.", cap(bad), severity=sev)
        else:
            yield Result(PASS, p.scope, f"{len(agents)} agent identities are read-only and federated or temporary.")


@check("C2", "C", "Agent and automation service accounts are not Project Owner", "high",
       why="An agent driving the Atlas Admin API (for example, the MCP Server's Atlas tools) with Project Owner "
           "can open the network, create database users or delete clusters on the strength of one injected prompt.",
       fix="Give agent service accounts Project Read Only, or a narrow role such as Project Cluster Manager when "
           "they must act; never Project Owner.")
def agent_service_accounts(ctx):
    for p in ctx.projects:
        res = p.res("serviceAccounts")
        if not res.ok:
            yield unknown(p.scope, res, "project service accounts")
            continue
        agents = _agent_service_accounts(p)
        if not agents:
            yield Result(MANUAL, p.scope, f"No service account is recognisably used by an agent "
                                          f"({len(res.items)} service account(s) in the project).",
                         ["Confirm in interview whether MCP servers or agents use any of these accounts."])
            continue
        owners = [sa.get("name") for sa in agents if "GROUP_OWNER" in (sa.get("roles") or [])]
        if owners:
            yield Result(FAIL, p.scope, f"{len(owners)} agent service account(s) hold Project Owner.", cap(owners))
        else:
            yield Result(PASS, p.scope, f"{len(agents)} agent service account(s), none with Project Owner.")


@check("C3", "C", "Sample documents are not sent to AI features", "medium",
       why="With sample-document passing on, Data Explorer's natural-language query feature sends real field "
           "values to the AI model, which can put regulated data outside your control boundary.",
       fix="Project Settings: turn off 'Enable sending sample field values' for projects holding regulated data; "
           "set organization-wide AI policy in Organization Settings.")
def genai_sample_docs(ctx):
    for p in ctx.projects:
        res = p.res("settings")
        if not res.ok:
            yield unknown(p.scope, res, "project settings")
            continue
        s = res.obj
        if s.get("isDataExplorerGenAISampleDocumentPassingEnabled"):
            yield Result(FAIL, p.scope, "Data Explorer sends sample document values to the AI model.")
        else:
            yield Result(PASS, p.scope, "Sample document values are not sent to AI features.")


@check("C4", "C", "AI feature use is a deliberate organization decision", "info",
       why="AI features in the Atlas UI touch schemas and queries. Leaving them on should be a recorded policy "
           "decision, not a default.",
       fix="Record the decision; turn off Generative AI features in Organization Settings if policy prohibits them.")
def genai_org(ctx):
    res = ctx.org("settings")
    if not res.ok:
        yield unknown("org", res, "organization settings")
        return
    on = res.obj.get("genAIFeaturesEnabled")
    yield Result(MANUAL, "org", f"Generative AI features are {'ON' if on else 'OFF'} for the organization.",
                 ["Confirm this matches the customer's AI usage policy."])


@check("C5", "C", "Inventory of agents, copilots and MCP servers", "high",
       why="Shadow AI cannot be governed: unknown agents holding real credentials are the fastest-growing "
           "unmanaged access path to data.",
       fix="Maintain an inventory: agent, owner, identity, roles, data touched, read-only or write, MCP server "
           "configuration. Review it at the same cadence as user access.")
def agent_inventory(ctx):
    yield Result(MANUAL, "org", "Not observable through the Admin API.",
                 ["Ask: which agents, copilots and MCP servers touch production data, who approved them, and "
                  "which identity each uses?"])
