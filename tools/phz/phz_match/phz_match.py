#!/usr/bin/env python3
"""Map workload VPCs to the shared VPC endpoint PHZs in a shared services account.

Centralized endpoint pattern: a hub VPC in the shared services (PHZ) account hosts
interface endpoints with private DNS disabled, and one private hosted zone per service
DNS name (e.g. ``ssm.us-east-1.amazonaws.com``) aliases the service name to the endpoint.
Workload VPCs resolve the service through the endpoint once they are associated with
that PHZ.

This tool lists the workload account's VPCs, cross-references them against the endpoint
PHZs in the shared services account, and maps each VPC to the zone it uses for each
service, that zone's VPC endpoint, and the hub VPC hosting the endpoint. Zones in the
shared services account that share a name (prod, non-prod, ...) count as one service.
Several workload accounts (repeat ``--vpc-profile``) and Regions (repeat ``--region``) can be
mapped in one run. Each row is associated, authorized (waiting for the VPC owner to associate), missing,
or in conflict (the VPC already uses a same-name zone from outside the shared services
account, such as its own endpoint's private DNS zone). ``--plan FILE`` writes the
phz_assoc-style AWS CLI script for the missing rows that have exactly one candidate zone.
``-o coverage`` prints only the coverage grids (VPC x service per Region); ``-o html --coverage-only``
writes a report with just those.

Read-only: it never changes AWS resources.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import logging
import os
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phz_assoc"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
import secure_io  # noqa: E402

from lib.aws_common import (  # noqa: E402
    DEFAULT_REGION,
    AccountContext,
    AccountSessions,
    ClientError,
    VpcRef,
    add_account_args,
    add_common_args,
    add_output_args,
    configure_logging,
    log_client_error,
    normalize_zone_id,
    parse_tag_filters,
    parse_vpc_refs,
    render,
    split_csv,
    tags_match,
    tags_to_dict,
    zone_name,
)
from lib.route53_helpers import Zone, list_authorizations, load_vpcs, select_zones, zones_by_vpc  # noqa: E402

import phz_assoc  # noqa: E402
from pm_html import STATUS_TEXT, coverage_grids, render_html, worst_status  # noqa: E402
from botocore.exceptions import BotoCoreError  # noqa: E402

log = logging.getLogger("phz_match")

ASSOCIATED = "associated"
AUTHORIZED = "authorized"
MISSING = "missing"
CONFLICT = "conflict"
NO_COVERAGE = "no-coverage"
STATUSES = (ASSOCIATED, AUTHORIZED, MISSING, CONFLICT, NO_COVERAGE)
PLANNED = (MISSING, AUTHORIZED)

VPCE_ID_RE = re.compile(r"^(vpce-[0-9a-f]{8,17})(?:-|$)")
REGION_RE = re.compile(r"^[a-z]{2}(?:-gov|-iso[a-z]*)?-[a-z]+-\d+$")
VPCE_SERVICE = "vpce.amazonaws.com"


# --------------------------------------------------------------------------- endpoint PHZ detection


def parse_vpce_target(name: str) -> tuple[str, str] | None:
    """(vpce_id, region) for an interface endpoint DNS name, else None.

    Handles trailing dots, case, wildcard (``*.vpce-...``) and zonal names, multi-label
    service names (``ecr.dkr``) and the China partition (``.vpce.amazonaws.com.cn``).
    """
    n = name.strip().lower().rstrip(".")
    n = n.removeprefix("*.")
    labels = n.split(".")
    try:
        i = len(labels) - 1 - labels[::-1].index("vpce")
    except ValueError:
        return None
    if labels[i + 1 : i + 3] != ["amazonaws", "com"] or labels[i + 3 :] not in ([], ["cn"]) or i < 2:
        return None
    region = labels[i - 1]
    m = VPCE_ID_RE.match(labels[0])
    if not m or not REGION_RE.match(region):
        return None
    return m.group(1), region


def record_targets(record: dict[str, Any]) -> list[str]:
    """DNS names a record points at: alias target (A/AAAA) or CNAME values."""
    if record.get("AliasTarget"):
        return [record["AliasTarget"]["DNSName"]]
    if record.get("Type") == "CNAME":
        return [rr["Value"] for rr in record.get("ResourceRecords", [])]
    return []


@dataclass
class EndpointZone:
    zone_id: str
    name: str
    endpoints: dict[str, str] = field(default_factory=dict)  # vpce_id -> region
    associated: set[tuple[str, str]] = field(default_factory=set)  # (region, vpc_id)
    authorized: set[tuple[str, str]] = field(default_factory=set)
    hub_vpcs: set[str] = field(default_factory=set)
    services: set[str] = field(default_factory=set)
    hubs: dict[str, str] = field(default_factory=dict)  # vpce_id -> "vpc-… (Name)" in the PHZ account

    @property
    def regions(self) -> set[str]:
        return set(self.endpoints.values())


def zone_endpoints(route53, zone_id: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for page in route53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rec in page["ResourceRecordSets"]:
            if rec.get("Type") not in ("A", "AAAA", "CNAME"):
                continue
            for target in record_targets(rec):
                hit = parse_vpce_target(target)
                if hit:
                    out[hit[0]] = hit[1]
    return out


def describe_hub_endpoints(sessions: AccountSessions, account: str, zones: Sequence[EndpointZone]) -> None:
    """Fill hub VPC / service name from the endpoints, where the PHZ account can see them.

    Lists every endpoint the account can see in each Region and matches the IDs locally:
    VpcEndpointIds fails the whole call if one ID is in another account, and EC2 rejects a
    vpc-endpoint-id filter with InvalidFilter.
    """
    by_region: dict[str, set[str]] = {}
    for z in zones:
        for vid, region in z.endpoints.items():
            by_region.setdefault(region, set()).add(vid)
    found: dict[str, dict[str, Any]] = {}
    for region, ids in sorted(by_region.items()):
        try:
            ec2 = sessions.client("ec2", account, region)
            for page in ec2.get_paginator("describe_vpc_endpoints").paginate():
                for ep in page.get("VpcEndpoints", []):
                    if ep["VpcEndpointId"] in ids:
                        found[ep["VpcEndpointId"]] = ep
        except ClientError as e:
            log.warning("Cannot describe endpoints in %s (%s): hub VPCs unknown there", region, e.response["Error"]["Code"])
    names: dict[str, str] = {}
    for region in sorted(by_region):
        vpc_ids = sorted({ep["VpcId"] for vid, ep in found.items() if vid in by_region[region]})
        try:
            ec2 = sessions.client("ec2", account, region)
            for i in range(0, len(vpc_ids), 200):
                for page in ec2.get_paginator("describe_vpcs").paginate(Filters=[{"Name": "vpc-id", "Values": vpc_ids[i : i + 200]}]):
                    for v in page["Vpcs"]:
                        names[v["VpcId"]] = tags_to_dict(v.get("Tags")).get("Name", "")
        except ClientError as e:
            log.warning("Cannot describe hub VPCs in %s (%s): names unknown there", region, e.response["Error"]["Code"])
    for z in zones:
        for vid in z.endpoints:
            ep = found.get(vid)
            if ep:
                z.hub_vpcs.add(ep["VpcId"])
                z.services.add(ep.get("ServiceName", ""))
                name = names.get(ep["VpcId"])
                z.hubs[vid] = f"{ep['VpcId']} ({name})" if name else ep["VpcId"]
            else:
                log.debug("Endpoint %s (zone %s) not visible from account %s", vid, z.name, account)


def gather_zones(sessions: AccountSessions, account: str, args: argparse.Namespace) -> list[EndpointZone]:
    route53 = sessions.client("route53", account)
    zones: list[Zone] = select_zones(
        route53,
        args.zone,
        args.zone_name,
        parse_tag_filters(args.zone_tag),
        parse_tag_filters(args.exclude_zone_tag),
        require_selector=False,
    )
    out: list[EndpointZone] = []
    for z in zones:
        if not z.private:
            continue
        eps = zone_endpoints(route53, z.zone_id)
        if not eps:
            log.debug("Zone %s (%s): no VPC endpoint records; skipped", z.zone_id, z.name)
            continue
        if not z.vpcs:
            load_vpcs(route53, z)
        ez = EndpointZone(z.zone_id, z.name, eps, set(z.vpcs), set(list_authorizations(route53, z.zone_id)))
        out.append(ez)
    log.info("PHZ account %s: %d endpoint PHZ(s) of %d private zone(s) selected", account, len(out), sum(z.private for z in zones))
    if out:
        describe_hub_endpoints(sessions, account, out)
    return out


# --------------------------------------------------------------------------- workload VPCs


@dataclass
class WorkloadVpc:
    vpc_id: str
    region: str
    account: str
    name: str = ""
    zones: list[dict[str, Any]] = field(default_factory=list)  # zones_by_vpc rows (any owner)


def gather_vpcs(sessions: AccountSessions, account: str, regions: Sequence[str], args: argparse.Namespace,
                remaining: set[str] | None = None) -> list[WorkloadVpc]:
    """Owned VPCs of ``account`` in ``regions``. With --vpc, ``remaining`` holds the IDs not found yet (shared across
    accounts): each ID found as an owned VPC is removed from it, and the search stops once it is empty, since a VPC ID
    belongs to one account and one Region."""
    wanted = remaining if remaining is not None else set(args.vpc or [])
    by_id = bool(args.vpc)
    include = parse_tag_filters(args.vpc_tag)
    exclude = parse_tag_filters(args.exclude_vpc_tag)
    route53 = sessions.client("route53", account)
    out: list[WorkloadVpc] = []
    for region in regions:
        if by_id and not wanted:
            log.debug("Every --vpc found; not reading %s in %s", account, region)
            break
        ec2 = sessions.client("ec2", account, region)
        shared = 0
        filters = [{"Name": "vpc-id", "Values": sorted(wanted)}] if wanted else []
        for page in ec2.get_paginator("describe_vpcs").paginate(Filters=filters):
            for v in page["Vpcs"]:
                if v["OwnerId"] != account:
                    shared += 1  # RAM-shared: only the owner can associate it with a PHZ (it stays wanted for the owner)
                    continue
                wanted.discard(v["VpcId"])
                tags = tags_to_dict(v.get("Tags"))
                if not tags_match(tags, include, exclude):
                    continue
                out.append(WorkloadVpc(v["VpcId"], region, account, tags.get("Name", "")))
        if shared:
            log.info("%s: skipped %d VPC(s) shared to %s by another account (the owner must associate them)", region, shared, account)
    for v in out:
        v.zones = zones_by_vpc(route53, v.vpc_id, v.region)
    log.info("VPC account %s: %d VPC(s) in %s", account, len(out), ", ".join(regions))
    return out


# --------------------------------------------------------------------------- matching


def conflict_note(z: dict[str, Any]) -> str:
    owner = z.get("zone_owner") or "?"
    if owner == VPCE_SERVICE:
        return f"VPC has its own endpoint with private DNS for {z['zone_name']} (zone {z['zone_id']})"
    return f"VPC is already associated with {z['zone_id']} {z['zone_name']} (owner {owner})"


def hub_labels(z: EndpointZone) -> list[str]:
    """'vpce-… → vpc-… (Name)' for each of the zone's endpoints; the hub is '?' when the PHZ account can't see the endpoint."""
    return [f"{vid} → {z.hubs.get(vid, '?')}" for vid in sorted(z.endpoints)]


def match(vpcs: Sequence[WorkloadVpc], zones: Sequence[EndpointZone], any_region: bool = False,
          phz_account: str | None = None) -> list[dict[str, Any]]:
    """Pure: one row per (workload VPC, endpoint PHZ name), plus a no-coverage row for VPCs with no candidate name.

    Zones in the PHZ account that share a name (prod, non-prod, …) are one group: a VPC can be associated
    with only one of them, and any one of them covers the service. A name is a candidate for a VPC when the
    VPC is associated with / authorized for one of its zones (any Region), or one of its zones has an endpoint
    in the VPC's Region (every Region with ``any_region``).

    associated: the VPC uses one of the group's zones (that zone, its endpoints and hub VPCs are shown)
    conflict:   the VPC uses a zone of that name owned outside ``phz_account`` (its own endpoint's private DNS,
                another account). A same-name zone of ``phz_account`` that wasn't selected (--zone / --zone-tag,
                no endpoint records) counts as associated, with a note
    authorized: one of the group's zones has authorized the VPC; the VPC owner still has to associate. With
                several authorizing zones none is proposed
    missing:    none of the above. The zone is proposed only when exactly one zone in the group fits the VPC's Region
    """
    hubs = {v for z in zones for v in z.hub_vpcs}
    groups: dict[str, list[EndpointZone]] = {}
    for z in sorted(zones, key=lambda z: z.zone_id):
        groups.setdefault(z.name, []).append(z)
    rows: list[dict[str, Any]] = []
    for v in vpcs:
        if v.vpc_id in hubs:
            log.info("Skipping %s: it hosts the shared endpoints", v.vpc_id)
            continue
        key = (v.region, v.vpc_id)
        base = {"vpc_account": v.account, "vpc_region": v.region, "vpc_id": v.vpc_id, "vpc_name": v.name}
        by_name: dict[str, list[dict[str, Any]]] = {}
        for vz in v.zones:
            by_name.setdefault(vz["zone_name"], []).append(vz)
        names = [n for n, g in groups.items()
                 if any_region or any(v.region in z.regions or key in z.associated or key in z.authorized for z in g)]
        if not names:
            rows.append({**base, "zone_name": "", "zone_id": "", "status": NO_COVERAGE, "endpoint_region": "",
                         "endpoints": [], "note": f"no endpoint PHZ for {v.region}"})
            continue
        for name in sorted(names):
            group = groups[name]
            ids = {z.zone_id for z in group}
            zone: EndpointZone | None = None
            note = ""
            others = [o for o in by_name.get(name, []) if o["zone_id"] not in ids]
            own = [o for o in others if phz_account and o.get("zone_owner") == phz_account]
            foreign = [o for o in others if o not in own]
            unselected = ""
            if assoc := [z for z in group if key in z.associated]:
                status, zone = ASSOCIATED, assoc[0]
            elif foreign:
                status, note = CONFLICT, "; ".join(conflict_note(o) for o in foreign)
            elif own:
                status, unselected = ASSOCIATED, own[0]["zone_id"]
                note = "uses a zone of the shared services account that isn't in the selection (--zone / --zone-tag, or no endpoint records)"
            elif auth := [z for z in group if key in z.authorized]:
                status, note = AUTHORIZED, "authorization exists; VPC owner must associate"
                if len(auth) == 1:
                    zone = auth[0]
                else:
                    note = f"{len(auth)} zones have authorized the VPC, choose one: {', '.join(z.zone_id for z in auth)}"
            else:
                status = MISSING
                fits = [z for z in group if v.region in z.regions] or group
                if len(fits) == 1:
                    zone = fits[0]
                else:
                    note = f"{len(fits)} candidate zones, choose one: " + "; ".join(
                        f"{z.zone_id} (hub {', '.join(sorted(set(z.hubs.values()))) or '?'})" for z in fits)
            row = {**base, "zone_name": name, "zone_id": zone.zone_id if zone else unselected, "status": status,
                   "endpoint_region": ", ".join(sorted(zone.regions)) if zone else "",
                   "endpoints": hub_labels(zone) if zone else [], "note": note}
            rows.append(row)
    return rows


# --------------------------------------------------------------------------- plan


def build_plan(rows: Sequence[dict[str, Any]], zones: Sequence[EndpointZone], phz_account: str,
               keep_authorization: bool = False) -> list[phz_assoc.Step]:
    """phz_assoc steps for missing/authorized rows that name a zone; conflicts and missing rows with several
    candidate zones are kept as skipped steps with the reason."""
    by_id = {z.zone_id: z for z in zones}
    steps: list[phz_assoc.Step] = []
    for r in rows:
        if r["status"] not in PLANNED + (CONFLICT,):
            continue
        if r["status"] == CONFLICT or not r["zone_id"]:
            why = f"conflict: {r['note']}" if r["status"] == CONFLICT else f"no single zone: {r['note']}"
            steps.append(phz_assoc.Step(
                action=phz_assoc.ASSOCIATE, side="vpc", account=r["vpc_account"], zone_id=r["zone_id"] or "?",
                zone_name=r["zone_name"], vpc_id=r["vpc_id"], vpc_region=r["vpc_region"], skipped=why,
            ))
            continue
        z = by_id[r["zone_id"]]
        state = phz_assoc.ZoneState(z.zone_id, z.name, set(z.associated), set(z.authorized))
        ref = VpcRef(r["vpc_id"], r["vpc_region"], r["vpc_account"])
        steps.extend(phz_assoc.build_plan("associate", [state], [ref], phz_account, keep_authorization=keep_authorization))
    steps.sort(key=lambda s: (s.phase, s.account))
    return steps


def plan_script(steps: list[phz_assoc.Step], phz_account: str, vpc_profile: str | Mapping[str, str | None] | None,
                phz_profile: str | None) -> str:
    """``vpc_profile``: one profile for every VPC-owner command, or {vpc account: profile} for several workload accounts."""
    multi = isinstance(vpc_profile, Mapping)
    for s in steps:
        if s.side == "phz":
            s.profile = phz_profile
        else:
            s.profile = vpc_profile.get(s.account) if multi else vpc_profile
        if multi and s.skipped and not s.skipped.startswith("account "):
            s.skipped = f"account {s.account}: {s.skipped}"  # SKIP lines print under whichever step header precedes them
        s.cli = "" if s.skipped else phz_assoc.cli_for(s, s.profile)
    return phz_assoc.render_script(steps, "associate", phz_account).replace("generated by phz_assoc.py", "generated by phz_match.py")


# --------------------------------------------------------------------------- HTML


def accounts_label(vpc_accounts: Sequence[str]) -> str:
    """Directory / file label for the workload accounts: the account, or 'acct1+acct2+…' (sorted) for several;
    'N-accounts-<hash>' once that gets too long for a file name."""
    label = "+".join(sorted(vpc_accounts))
    if len(label) > 64:
        label = f"{len(vpc_accounts)}-accounts-{hashlib.sha256(label.encode()).hexdigest()[:10]}"
    return label


def report_path(vpc_account: str, phz_account: str, reports_dir: str, coverage_only: bool = False) -> Path:
    """The current report, overwritten on every run: DIR/<vpc account(s)>/phz-match_<phz account>.html
    (phz-match-coverage_… for --coverage-only, so it never replaces the full report)."""
    stem = "phz-match-coverage" if coverage_only else "phz-match"
    return Path(reports_dir) / vpc_account / f"{stem}_{phz_account}.html"


def history_path(current: Path, reports_dir: str | None, now: dt.datetime) -> Path:
    """Timestamped copy: DIR/<YYYY-MM-DD>/<account>/<name>_<HHMMSS>.html, or next to --out FILE (same scheme as phz_review)."""
    if reports_dir is None:
        return current.with_name(f"{current.stem}_{now:%Y%m%d-%H%M%S}{current.suffix}")
    return Path(reports_dir) / now.date().isoformat() / current.parent.name / f"{current.stem}_{now:%H%M%S}{current.suffix}"


def zone_record(z: EndpointZone) -> dict[str, Any]:
    return {
        "zone_id": z.zone_id, "name": z.name, "regions": sorted(z.regions), "endpoints": sorted(z.endpoints),
        "hub_vpcs": sorted(set(z.hubs.values())) or sorted(z.hub_vpcs), "associated": sorted(z.associated), "authorized": sorted(z.authorized),
    }


def write_html(args: argparse.Namespace, rows: list[dict[str, Any]], zones: Sequence[EndpointZone], steps: list[phz_assoc.Step],
               vpc_accounts: Sequence[str], phz_account: str, regions: Sequence[str], script: str) -> Path:
    """Write the report to its current path (overwritten each run) and a timestamped copy. Returns the current path."""
    now = dt.datetime.now().astimezone()
    label = accounts_label(vpc_accounts)
    path = Path(args.out) if args.out else report_path(label, phz_account, args.reports_dir, args.coverage_only)
    copy = history_path(path, None if args.out else args.reports_dir, now)
    page = render_html({
        "vpc_account": ", ".join(sorted(vpc_accounts)),
        "multi_account": len(vpc_accounts) > 1,
        "phz_account": phz_account,
        "regions": list(regions) + (["(any Region)"] if args.any_region else []),
        "generated_at": now.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "rows": rows,
        "zones": [zone_record(z) for z in sorted(zones, key=lambda z: (z.name, z.zone_id))],
        "script": script,
        "active_steps": sum(1 for s in steps if not s.skipped),
        "script_name": f"phz-match_{label}_{phz_account}.sh",
        "coverage_only": args.coverage_only,
    }, STATUSES)
    for p in (copy, path):
        secure_io.write_private_text(p, page)
    log.info("Report history copy: %s", copy)
    return path


# --------------------------------------------------------------------------- terminal coverage grid


CELL_COLOR = {"associated": "\033[32m", "authorized": "\033[33m", "missing": "\033[31m", "conflict": "\033[31m"}
RESET = "\033[0m"


def display_width(text: str) -> int:
    """Terminal columns: wide / full-width characters (CJK, most emoji) take two."""
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - display_width(text))


def render_coverage(rows: Sequence[dict[str, Any]], multi_account: bool = False, stream=None) -> None:
    """Coverage grids on the terminal: one per Region, a row per VPC and a column per endpoint service, each cell the
    pair's (worst) status. Colored on a terminal unless NO_COLOR is set."""
    stream = stream or sys.stdout
    color = not os.getenv("NO_COLOR") and getattr(stream, "isatty", lambda: False)()
    if not rows:
        stream.write("No workload VPCs selected.\n")
        return
    out: list[str] = []
    for g in coverage_grids(rows, multi_account):
        out.append(g["region"])
        if not g["labels"]:
            out += [f"  No endpoint PHZ for {g['region']}: {len(g['vpcs'])} VPC(s) without coverage.", ""]
            continue
        names = [" ".join(x for x in (name, vid, f"({acct})" if multi_account else "") if x) for name, vid, acct in g["vpcs"]]
        vw = max(len("VPC"), *map(display_width, names))
        widths = [max(4, display_width(lbl)) for lbl in g["labels"]]
        out.append("  ".join(["VPC".ljust(vw), *(pad(lbl, w) for lbl, w in zip(g["labels"], widths))]).rstrip())
        out.append("  ".join(["-" * vw, *("-" * w for w in widths)]))
        for label, (_, vid, _) in zip(names, g["vpcs"]):
            cols = [pad(label, vw)]
            for lbl, w in zip(g["labels"], widths):
                cell = g["cells"].get((vid, lbl))
                st = worst_status(cell) if cell else ""
                text = pad(STATUS_TEXT[st] if st else "·", w)
                cols.append(f"{CELL_COLOR[st]}{text}{RESET}" if color and st else text)
            out.append("  ".join(cols).rstrip())
        out.append("")
    out.append("  ".join(f"{STATUS_TEXT[s]} {s}" for s in ("associated", "authorized", "missing", "conflict")) + "  · not applicable")
    stream.write("\n".join(out) + "\n")


# --------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Map workload-account VPCs to shared VPC endpoint PHZs in the shared services account (read-only).",
        conflict_handler="resolve",  # --region / --vpc-profile below replace the suite's single-value flags
    )
    add_common_args(p)
    add_account_args(p)
    p.add_argument("--region", action="append", metavar="REGION",
                   help="Region(s) to read VPCs from (repeatable / comma-separated; default AWS_REGION or us-east-1)")
    accounts = next(g for g in p._action_groups if g.title == "accounts")
    accounts.add_argument("--vpc-profile", action="append", metavar="PROFILE",
                   help="AWS profile for a workload (VPC) account; repeat (or comma-separate) to map several accounts in one run "
                        "(env VPCE_VPC_PROFILE)")
    add_output_args(p, extra=("html", "coverage"))
    p.add_argument("--coverage-only", action="store_true",
                   help="html: only the summary cards and coverage grids (no map, zone list or script), written to "
                        "phz-match-coverage_<phz account>.html so the full report is kept")
    p.add_argument("--out", metavar="FILE", help="html: write the report here instead of the reports directory (plus a timestamped copy next to it)")
    p.add_argument("--reports-dir", default=os.getenv("VPCE_REPORTS_DIR", "reports"), metavar="DIR",
                   help="html: the current report is DIR/<vpc account>/phz-match_<phz account>.html (overwritten each run), "
                        "with a timestamped copy in DIR/<date>/<vpc account>/ (default: ./reports, env VPCE_REPORTS_DIR)")
    z = p.add_argument_group("PHZ selection (PHZ account; default: every private zone with VPC endpoint records)")
    z.add_argument("--zone", action="append", default=[], metavar="ID|ARN", help="Hosted zone ID/ARN (repeatable / comma-separated)")
    z.add_argument("--zone-name", action="append", default=[], metavar="GLOB", help="Zone name glob, e.g. '*.us-east-1.amazonaws.com'")
    z.add_argument("--zone-tag", action="append", metavar="KEY[=V1,V2]", help="Select PHZs by tag")
    z.add_argument("--exclude-zone-tag", action="append", metavar="KEY[=V1,V2]", help="Exclude PHZs by tag")
    v = p.add_argument_group("VPC selection (VPC account; default: every VPC it owns in --vpc-region)")
    v.add_argument("--vpc-region", action="append", metavar="REGION", help="Region(s) to read VPCs from, instead of --region (repeatable / comma-separated)")
    v.add_argument("--vpc", action="append", metavar="ID", help="Only these VPC IDs (repeatable / comma-separated; read in --vpc-region)")
    v.add_argument("--vpc-tag", action="append", metavar="KEY[=V1,V2]", help="Select VPCs by tag")
    v.add_argument("--exclude-vpc-tag", action="append", metavar="KEY[=V1,V2]", help="Exclude VPCs by tag")
    m = p.add_argument_group("matching and output")
    m.add_argument("--any-region", action="store_true", help="Pair VPCs with endpoint PHZs in every Region, not only their own")
    m.add_argument("--status", action="append", metavar="STATUS", help=f"Only show these statuses (repeatable / comma-separated: {', '.join(STATUSES)}). table/json/csv only; "
                   "the HTML report holds every row and filters in the page")
    m.add_argument("--plan", metavar="FILE", help="Write an AWS CLI script that associates the missing/authorized pairs")
    m.add_argument("--keep-authorization", action="store_true", help="--plan: don't delete cross-account authorizations afterwards")
    m.add_argument("--cli-vpc-profile", help="--plan: profile written into VPC-owner commands (one workload account only)")
    m.add_argument("--cli-phz-profile", help="--plan: profile written into PHZ-owner commands")
    return p


COLUMNS_MULTI = ["vpc_account", "vpc_region", "vpc_id", "vpc_name", "zone_name", "zone_id", "status", "endpoints", "note"]
COLUMNS = ["vpc_region", "vpc_id", "vpc_name", "zone_name", "zone_id", "status", "endpoints", "note"]
WIDE = ["vpc_account", "vpc_region", "vpc_id", "vpc_name", "zone_name", "zone_id", "status", "endpoint_region", "endpoints", "note"]


def parse_statuses(values: Iterable[str] | None) -> set[str] | None:
    if not values:
        return None
    out = {s.lower() for raw in values for s in split_csv(raw)}
    bad = out - set(STATUSES)
    if bad:
        raise ValueError(f"--status: unknown {', '.join(sorted(bad))} (choose from {', '.join(STATUSES)})")
    return out


def csv_list(values: Iterable[str] | None) -> list[str]:
    """Repeatable / comma-separated flag values, in order, without duplicates."""
    return list(dict.fromkeys(v for raw in values or [] for v in split_csv(raw)))


def vpc_sides(ctx: AccountContext, profiles: Sequence[str]) -> list[tuple[AccountSessions, str, str | None]]:
    """(sessions, account, profile) per workload account. Several --vpc-profile: one each; profiles that resolve to
    an account already read are skipped."""
    if len(profiles) <= 1:
        side = ctx.vpc_sessions()
        return [(side, ctx.vpc_account or side.caller_account, ctx.vpc_profile)]
    out: list[tuple[AccountSessions, str, str | None]] = []
    seen: dict[str, str] = {}
    for prof in profiles:
        side = AccountSessions(prof, ctx.region, ctx.role_name, ctx.external_id, label=f"VPC-side ({prof})",
                               fallback_profile=ctx.profile)
        acct = side.caller_account
        if acct in seen:
            log.warning("--vpc-profile %s is account %s, already read with --vpc-profile %s; skipped", prof, acct, seen[acct])
            continue
        seen[acct] = prof
        out.append((side, acct, prof))
    return out


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.verbose, args.quiet)
    try:
        if args.coverage_only and args.output not in ("html", "coverage"):
            raise ValueError(f"--coverage-only applies to -o html (-o coverage always shows only the grids), not -o {args.output}")
        args.zone = [normalize_zone_id(z) for raw in args.zone for z in split_csv(raw)]
        base_regions = csv_list(args.region) or [os.getenv("AWS_REGION") or DEFAULT_REGION]
        regions = csv_list(args.vpc_region) or base_regions
        for flag, rs in (("--region", base_regions), ("--vpc-region", regions)):
            if bad := [r for r in rs if not REGION_RE.match(r)]:
                raise ValueError(f"{flag}: '{bad[0]}' is not a Region name")
        args.region = base_regions[0]  # session default Region; VPCs are read in every one of `regions`
        vpc_profiles = csv_list(args.vpc_profile or ([os.environ["VPCE_VPC_PROFILE"]] if os.getenv("VPCE_VPC_PROFILE") else []))
        args.vpc_profile = vpc_profiles[0] if vpc_profiles else None
        ctx = AccountContext.from_args(args)
        if len(vpc_profiles) > 1:
            if ctx.vpc_account:
                raise ValueError("--account / --vpc-account (or env VPCE_ACCOUNT / VPCE_VPC_ACCOUNT, also read from .env) "
                                 "name one VPC account; unset them with several --vpc-profile (each profile's own account "
                                 "is used), and use --phz-account / VPCE_PHZ_ACCOUNT for the PHZ side")
            if args.cli_vpc_profile:
                raise ValueError("--cli-vpc-profile takes one profile; with several --vpc-profile each account's "
                                 "--vpc-profile is written into its commands")
        args.vpc = [ref.vpc_id for ref in parse_vpc_refs(args.vpc or [], None, None)]
        statuses = parse_statuses(args.status)
        phz_side = ctx.phz_sessions()
        phz_account = ctx.phz_account or phz_side.caller_account
        sides = vpc_sides(ctx, vpc_profiles)
        zones = gather_zones(phz_side, phz_account, args)
        if not zones:
            raise LookupError(f"No PHZ in account {phz_account} has records pointing at a VPC endpoint")
        remaining = set(args.vpc) if args.vpc else None
        vpcs = []
        for side, acct, _ in sides:
            if remaining is not None and not remaining:
                log.info("Every --vpc found; account %s not searched", acct)
                continue
            vpcs += gather_vpcs(side, acct, regions, args, remaining)
        if unknown := remaining:
            log.warning("--vpc not found as an owned VPC in %s: %s", ", ".join(regions), ", ".join(sorted(unknown)))
    except (ValueError, LookupError, PermissionError) as e:
        log.error("%s", e)
        return 2
    except ClientError as e:
        log_client_error(e)
        return 1
    except BotoCoreError as e:  # no credentials, unknown profile, endpoint unreachable
        log.error("%s", e)
        return 1

    vpc_accounts = [acct for _, acct, _ in sides]
    multi = len(vpc_accounts) > 1
    rows = match(vpcs, zones, args.any_region, phz_account)
    if args.plan or args.output == "html":
        vpc_prof, phz_prof = phz_assoc.cli_profiles(args)
        if multi:
            vpc_prof = {acct: prof for _, acct, prof in sides}
        steps = build_plan(rows, zones, phz_account, args.keep_authorization)
        script = plan_script(steps, phz_account, vpc_prof, phz_prof)
        if args.plan:
            secure_io.write_private_text(args.plan, script)
            active = sum(1 for s in steps if not s.skipped)
            log.info("Wrote %s: %d step(s), %d skipped", args.plan, active, len(steps) - active)
    if args.output == "coverage":
        render_coverage(rows, multi)
    elif args.output == "html":
        print(write_html(args, rows, zones, steps, vpc_accounts, phz_account, regions, script))
    else:
        shown = [r for r in rows if statuses is None or r["status"] in statuses]
        render(shown, WIDE if args.output != "table" else COLUMNS_MULTI if multi else COLUMNS, args.output, highlight=lambda r: r["status"] != ASSOCIATED)
    counts = {s: sum(r["status"] == s for r in rows) for s in STATUSES}
    log.info("VPC %s -> PHZ %s: %s", ", ".join(vpc_accounts), phz_account, ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "nothing to compare")
    return 0


if __name__ == "__main__":
    sys.exit(main())
