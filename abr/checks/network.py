"""Domain D: network exposure."""
import ipaddress

from .base import FAIL, PASS, Result, cap, check, unknown

MAX_ENTRIES = 50
BROAD_V4_PREFIX = 16   # /16 or wider = 65k+ addresses
WIDE_V4_PREFIX = 24    # wider than /24 is flagged for review


def _entries(p):
    out = []
    for e in p.res("accessList").items:
        raw = e.get("cidrBlock") or e.get("ipAddress")
        if e.get("awsSecurityGroup"):
            out.append((e, None, f"sg:{e['awsSecurityGroup']}"))
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except (TypeError, ValueError):
            net = None
        out.append((e, net, raw))
    return out


def _label(e, raw):
    c = (e.get("comment") or "").strip()
    return f"{raw}" + (f" ({c[:40]})" if c else " (no comment)")


@check("D1", "D", "No internet-wide access-list entry", "critical",
       why="0.0.0.0/0 exposes the cluster login prompt to every host on the internet, including automated "
           "AI-driven scanners and credential-stuffing bots. Password strength then becomes the only control.",
       fix="Delete 0.0.0.0/0 (and ::/0); use Private Endpoints or specific egress IPs, and temporary entries for "
           "ad hoc access.",
       auto_critical=True)
def open_to_world(ctx):
    for p in ctx.projects:
        res = p.res("accessList")
        if not res.ok:
            yield unknown(p.scope, res, "IP access list")
            continue
        hits = [_label(e, raw) for e, net, raw in _entries(p) if net is not None and net.prefixlen == 0]
        if hits:
            yield Result(FAIL, p.scope, "The project accepts connections from any IP address.", hits)
        else:
            yield Result(PASS, p.scope, "No 0.0.0.0/0 or ::/0 entries.")


@check("D2", "D", "No overly broad CIDR ranges", "high",
       why="Wide ranges such as a whole cloud region or ISP block let unrelated tenants reach the login prompt.",
       fix=f"Narrow IPv4 ranges to /{WIDE_V4_PREFIX} or tighter (IPv6 /64), or replace them with Private Endpoints.")
def broad_cidrs(ctx):
    for p in ctx.projects:
        res = p.res("accessList")
        if not res.ok:
            yield unknown(p.scope, res, "IP access list")
            continue
        very, wide = [], []
        for e, net, raw in _entries(p):
            if net is None or net.prefixlen == 0:
                continue
            if net.version == 4 and net.prefixlen <= BROAD_V4_PREFIX or net.version == 6 and net.prefixlen < 48:
                very.append(_label(e, raw))
            elif net.version == 4 and net.prefixlen < WIDE_V4_PREFIX or net.version == 6 and net.prefixlen < 64:
                wide.append(_label(e, raw))
        if very or wide:
            yield Result(FAIL, p.scope, f"{len(very)} very broad (/{BROAD_V4_PREFIX} or wider) and {len(wide)} broad "
                                        "range(s).", cap(very + wide), severity="high" if very else "medium")
        else:
            yield Result(PASS, p.scope, f"All entries are /{WIDE_V4_PREFIX} or narrower.")


@check("D3", "D", "Access list is small, documented and time-bound", "medium",
       why="Large, undocumented access lists accumulate stale home, VPN and contractor IPs that nobody can vouch "
           "for, and that someone else may now hold.",
       fix=f"Keep under {MAX_ENTRIES} entries, require a comment naming owner and purpose, and use expiring "
           "(temporary) entries for people.")
def access_list_hygiene(ctx):
    for p in ctx.projects:
        res = p.res("accessList")
        if not res.ok:
            yield unknown(p.scope, res, "IP access list")
            continue
        entries = _entries(p)
        n = len(entries)
        nocomment = sum(1 for e, _, _ in entries if not (e.get("comment") or "").strip())
        temporary = sum(1 for e, _, _ in entries if e.get("deleteAfterDate"))
        problems = []
        if n > MAX_ENTRIES:
            problems.append(f"{n} entries (target <= {MAX_ENTRIES})")
        if nocomment:
            problems.append(f"{nocomment} entries without a comment")
        ev = [f"{temporary} of {n} entries are temporary (auto-expiring)"]
        if problems:
            yield Result(FAIL, p.scope, "; ".join(problems) + ".", ev,
                         severity="high" if n > 2 * MAX_ENTRIES else None)
        else:
            yield Result(PASS, p.scope, f"{n} documented entries.", ev)


@check("D4", "D", "Private connectivity for each cloud in use", "medium",
       why="Private Endpoints and peering keep database traffic off the public internet and let you remove "
           "public access-list entries entirely.",
       fix="Create a Private Endpoint (AWS PrivateLink, Azure Private Link or GCP Private Service Connect) for "
           "each cloud and region with clusters, and connect application VPCs to it.")
def private_connectivity(ctx):
    for p in ctx.projects:
        providers = sorted({prov for c in p.clusters for prov in c.providers})
        if not providers:
            yield Result(PASS, p.scope, "No clusters in the project.")
            continue
        missing, ev = [], []
        for prov in providers:
            pe = p.res(f"privateEndpoint.{prov}")
            peers = p.res(f"peers.{prov}")
            if not pe.ok and not peers.ok:
                yield unknown(p.scope, pe, f"private endpoints for {prov}")
                continue
            connected = []
            for svc in pe.items:
                n = len(svc.get("interfaceEndpoints") or svc.get("privateEndpoints") or svc.get("endpointGroupNames")
                        or [])
                if svc.get("status") == "AVAILABLE" and n:
                    connected.append(f"{svc.get('regionName')}: {n} endpoint(s)")
                else:
                    ev.append(f"{prov} {svc.get('regionName')}: endpoint service {svc.get('status')} with no "
                              "connected endpoint")
            active_peers = [x for x in peers.items if x.get("status") in ("AVAILABLE", "ACTIVE")]
            if connected or active_peers:
                ev.append(f"{prov}: " + ", ".join(connected + [f"{len(active_peers)} active peering(s)"]))
            else:
                missing.append(prov)
        if missing:
            yield Result(FAIL, p.scope, f"No connected private endpoint or peering for: {', '.join(missing)}.", ev)
        else:
            yield Result(PASS, p.scope, "Every cloud in use has private connectivity.", ev)
