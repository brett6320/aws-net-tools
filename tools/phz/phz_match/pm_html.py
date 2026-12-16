"""Self-contained HTML report for phz_match.

Layout:
  header and summary cards (one per status, plus VPC / endpoint PHZ counts)
  Coverage: one matrix per Region, workload VPCs x endpoint services, each cell the pair's status
  VPC → endpoint map: one row per VPC x endpoint PHZ name (zone, VPCE, hub VPC, status), filterable and sortable
  Endpoint PHZs: the shared services zones with their endpoints, hub VPCs and association counts
  Association script: the --plan script for the missing / authorized pairs, with copy and download.
            It is never run from the page.

``coverage_only`` keeps the header, the cards and the Coverage matrices.

Inline CSS and JS only; styles and theme toggle shared with the phz_review report.
"""
from __future__ import annotations

import html
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "phz_review"))

from phz_html import CSS  # noqa: E402

STATUS_PILL = {"associated": "ok", "authorized": "warn", "missing": "bad", "conflict": "bad", "no-coverage": ""}
STATUS_TEXT = {"associated": "✓", "authorized": "auth", "missing": "—", "conflict": "!", "no-coverage": ""}

EXTRA_CSS = """
table.matrix{border-collapse:collapse;font-size:12.5px}
table.matrix th,table.matrix td{border:1px solid var(--line);padding:3px 6px;text-align:center;white-space:nowrap}
table.matrix th.v,table.matrix td.v{text-align:left;position:sticky;left:0;background:var(--card)}
table.matrix thead th{color:var(--muted);font-weight:500;vertical-align:bottom}
table.matrix thead th span{writing-mode:vertical-rl;transform:rotate(180deg);display:inline-block;max-height:220px}
table.matrix td.ok{color:var(--ok);background:var(--okbg)}table.matrix td.bad{color:var(--bad);background:var(--badbg)}
table.matrix td.warn{color:var(--warn);background:var(--warnbg)}
.legend{display:flex;gap:12px;flex-wrap:wrap;margin:6px 0 10px;font-size:12px}
.btns{display:flex;gap:8px;margin:8px 0}
table.grid td.n{white-space:nowrap}
"""

JS = r"""
(function () {
  var sel = document.getElementById("f-status"), q = document.getElementById("f-text"), tb = document.querySelector("#pairs tbody");
  function apply() {
    var s = sel.value, t = q.value.toLowerCase(), n = 0, rows = tb.querySelectorAll("tr");
    rows.forEach(function (r) {
      var hit = (!s || r.dataset.status === s) && (!t || r.textContent.toLowerCase().indexOf(t) >= 0);
      r.style.display = hit ? "" : "none"; if (hit) n++;
    });
    document.getElementById("pairs-n").textContent = n + " of " + rows.length;
  }
  if (sel) { sel.addEventListener("change", apply); q.addEventListener("input", apply); apply(); }  // absent in coverage-only reports
  document.querySelectorAll("table.grid").forEach(function (t) {
    t.querySelectorAll("th").forEach(function (th, i) {
      th.addEventListener("click", function () {
        var asc = !th.classList.contains("asc"), body = t.tBodies[0];
        t.querySelectorAll("th").forEach(function (h) { h.classList.remove("asc", "desc"); });
        th.classList.add(asc ? "asc" : "desc");
        Array.from(body.rows).sort(function (a, b) {
          var x = a.cells[i].textContent, y = b.cells[i].textContent;
          return (asc ? 1 : -1) * x.localeCompare(y, undefined, {numeric: true});
        }).forEach(function (r) { body.appendChild(r); });
      });
    });
  });
  if (sel) document.querySelectorAll("td[data-goto]").forEach(function (td) {
    td.style.cursor = "pointer";
    td.addEventListener("click", function () {
      sel.value = ""; q.value = td.dataset.goto; apply();
      document.getElementById("pairs").scrollIntoView({behavior: "smooth"});
    });
  });
  var copy = document.getElementById("copy");
  if (copy) {
    copy.addEventListener("click", function () {
      navigator.clipboard.writeText(document.getElementById("script").textContent).then(function () {
        copy.textContent = "Copied"; setTimeout(function () { copy.textContent = "Copy"; }, 1500);
      });
    });
    document.getElementById("dl").addEventListener("click", function () {
      var blob = new Blob([document.getElementById("script").textContent], {type: "text/x-shellscript"});
      var a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = copy.dataset.name;
      document.body.appendChild(a); a.click(); a.remove();
    });
  }
  document.querySelector(".themebtn").addEventListener("click", function () {
    var r = document.documentElement;
    r.setAttribute("data-theme", r.getAttribute("data-theme") === "light" ? "dark" : "light");
  });
})();
"""


def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


ZONE_REGION_RE = re.compile(r"\.([a-z]{2}(?:-gov|-iso[a-z]*)?-[a-z]+-\d+)\.amazonaws\.com(?:\.cn)?$")


def service_label(zone: str) -> str:
    """Short column label: the zone name without its '.<region>.amazonaws.com' suffix."""
    return ZONE_REGION_RE.sub("", zone) or zone


def _pill(status: str) -> str:
    return f'<span class="pill {STATUS_PILL.get(status, "")}">{_e(status)}</span>'


def _cards(d: dict, statuses: Sequence[str]) -> str:
    rows = d["rows"]
    stats = [(len({r["vpc_id"] for r in rows}), "workload VPCs", ""), (len(d["zones"]), "endpoint PHZs", "")]
    stats += [(sum(r["status"] == s for r in rows), s, "hl" if s != "associated" else "") for s in statuses]
    return '<div class="cards">' + "".join(
        f'<div class="stat {cls if n else ""}"><b>{n}</b><span>{_e(label)}</span></div>' for n, label, cls in stats
    ) + "</div>"


SEVERITY = ["conflict", "missing", "authorized", "associated"]


def coverage_grids(rows: Sequence[dict], multi_account: bool = False) -> list[dict]:
    """Pure: one grid per VPC Region (covered Regions first): ``region``, ``labels`` (service columns),
    ``vpcs`` [(name, vpc_id, account)], ``cells`` {(vpc_id, label): [rows]}. Shared by the HTML and terminal views."""
    def column(r: dict) -> str:
        """Service label; a service named for another Region (--any-region) gets its own column."""
        m = ZONE_REGION_RE.search(r["zone_name"])
        lbl = service_label(r["zone_name"])
        return lbl if not m or m.group(1) == r["vpc_region"] else f"{lbl} ({m.group(1)})"

    by_region: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_region[r["vpc_region"]].append(r)
    covered = {r["vpc_region"] for r in rows if r["zone_name"]}
    grids = []
    for region in sorted(by_region, key=lambda g: (g not in covered, g)):
        rr = by_region[region]
        cells: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for r in rr:
            if r["zone_name"]:
                cells[(r["vpc_id"], column(r))].append(r)
        grids.append({
            "region": region,
            "labels": sorted({lbl for _, lbl in cells}),
            "vpcs": sorted({(r["vpc_name"], r["vpc_id"], r["vpc_account"]) for r in rr},
                           key=lambda v: (v[2] if multi_account else "", v[0] == "", v[0].lower(), v[1])),
            "cells": dict(cells),
        })
    return grids


def worst_status(cell: Sequence[dict]) -> str:
    return min(cell, key=lambda r: SEVERITY.index(r["status"]))["status"]


def _matrices(rows: Sequence[dict], zones: Sequence[dict], multi_account: bool = False) -> str:
    if not rows:
        return '<p class="muted">No workload VPCs selected.</p>'
    out = []
    for g in coverage_grids(rows, multi_account):
        region, labels, vpcs, cells = g["region"], g["labels"], g["vpcs"], g["cells"]
        out.append(f"<h4>{_e(region)}</h4>")
        if not labels:
            out.append(f'<p class="muted">No endpoint PHZ for {_e(region)}: {len(vpcs)} VPC(s) without coverage.</p>')
            continue
        head = "".join(f'<th title="{_e(lbl)}"><span>{_e(lbl)}</span></th>' for lbl in labels)
        body = []
        for name, vid, acct in vpcs:
            tds = []
            for lbl in labels:
                cs = cells.get((vid, lbl), [])
                if not cs:
                    tds.append('<td class="muted">·</td>')
                    continue
                worst = worst_status(cs)
                tip = "; ".join(f"{r['zone_name']} {r['zone_id']}: {r['status']}" + "".join(f"\n{e}" for e in r["endpoints"])
                                + (f"\n{r['note']}" if r["note"] else "") for r in cs)
                tds.append(f'<td class="{STATUS_PILL[worst]}" title="{_e(tip)}" data-goto="{_e(vid)}">{STATUS_TEXT[worst]}</td>')
            label = f"{_e(name)} <code>{_e(vid)}</code>" if name else f"<code>{_e(vid)}</code>"
            if multi_account:
                label += f' <span class="muted">{_e(acct)}</span>'
            body.append(f'<tr><td class="v">{label}</td>{"".join(tds)}</tr>')
        out.append(f'<div class="tw"><table class="matrix"><thead><tr><th class="v">VPC</th>{head}</tr></thead>'
                   f'<tbody>{"".join(body)}</tbody></table></div>')
    return "".join(out)


def _pairs(rows: Sequence[dict], statuses: Sequence[str], multi_account: bool = False) -> str:
    acct = (lambda r: f'<td class="m">{_e(r["vpc_account"])}</td>') if multi_account else (lambda r: "")
    opts = "".join(f'<option value="{_e(s)}">{_e(s)}</option>' for s in statuses)
    trs = "".join(
        f'<tr data-status="{_e(r["status"])}">{acct(r)}<td class="m">{_e(r["vpc_region"])}</td><td class="m">{_e(r["vpc_id"])}</td>'
        f'<td class="n">{_e(r["vpc_name"])}</td><td class="m">{_e(r["zone_name"])}</td><td class="m">{_e(r["zone_id"])}</td>'
        f'<td>{_pill(r["status"])}</td><td class="m">{"<br>".join(_e(e) for e in r["endpoints"])}</td><td>{_e(r["note"])}</td></tr>'
        for r in rows
    )
    return (f'<div class="controls"><label>Status<select id="f-status"><option value="">all</option>{opts}</select></label>'
            f'<label>Search<input type="search" id="f-text" placeholder="VPC, zone, note…"></label>'
            f'<span class="muted" id="pairs-n"></span></div>'
            f'<div class="tw"><table class="grid" id="pairs"><thead><tr>{"<th>Account</th>" if multi_account else ""}<th>Region</th><th>VPC</th><th>Name</th><th>Zone</th>'
            f'<th>Zone ID</th><th>Status</th><th>Endpoint → hub VPC</th><th>Note</th></tr></thead><tbody>{trs}</tbody></table></div>')


def _zones(zones: Sequence[dict]) -> str:
    trs = "".join(
        f'<tr><td class="m">{_e(z["zone_id"])}</td><td class="m">{_e(z["name"])}</td><td class="m">{_e(", ".join(z["regions"]))}</td>'
        f'<td class="m">{_e(", ".join(z["endpoints"]))}</td><td class="m">{_e(", ".join(z["hub_vpcs"]) or "unknown")}</td>'
        f'<td>{len(z["associated"])}</td><td>{len(z["authorized"])}</td></tr>'
        for z in zones
    )
    return ('<div class="tw"><table class="grid"><thead><tr><th>Zone ID</th><th>Zone</th><th>Region</th><th>Endpoints</th>'
            f'<th>Hub VPC</th><th>Associated VPCs</th><th>Authorizations</th></tr></thead><tbody>{trs}</tbody></table></div>')


def render_html(d: dict, statuses: Sequence[str], theme: str = "dark") -> str:
    """``d``: vpc_account, phz_account, regions, generated_at, rows, zones, script, active_steps, script_name,
    optional multi_account and coverage_only (header, cards and Coverage only)."""
    if d["active_steps"]:
        plan = (f'<p class="muted">{d["active_steps"]} command(s) to associate the <b>missing</b> and <b>authorized</b> pairs, '
                'grouped by the account that runs them. Conflicts are listed as <code># SKIP</code>. Nothing runs from this page.</p>'
                f'<div class="btns"><button type="button" class="primary" id="copy" data-name="{_e(d["script_name"])}">Copy</button>'
                f'<button type="button" id="dl">Download .sh</button></div><pre class="script" id="script">{_e(d["script"])}</pre>')
    else:
        plan = '<p class="muted">Nothing to associate.</p>'
    details = (f'<div class="card"><h3>VPC → endpoint map</h3>{_pairs(d["rows"], statuses, d.get("multi_account", False))}</div>'
               f'<div class="card"><h3>Endpoint PHZs</h3>{_zones(d["zones"])}</div>'
               f'<div class="card"><h3>Association script</h3>{plan}</div>')
    legend = "".join(f'<span><span class="pill {STATUS_PILL[s]}">{STATUS_TEXT[s] or "·"}</span> {_e(s)}</span>'
                     for s in ("associated", "authorized", "missing", "conflict"))
    return f"""<!doctype html>
<html lang="en" data-theme="{_e(theme)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PHZ Match: {_e(d["vpc_account"])} → {_e(d["phz_account"])}</title><style>{CSS}{EXTRA_CSS}</style></head>
<body><main>
<div class="top"><div><h1>PHZ Match</h1>
<div class="muted">Workload VPCs in <code>{_e(d["vpc_account"])}</code> → shared VPC endpoint PHZs in <code>{_e(d["phz_account"])}</code> ·
Regions {_e(", ".join(d["regions"]))} · generated {_e(d["generated_at"])}</div></div>
<button class="themebtn" type="button" title="Toggle light/dark">◐ Theme</button></div>
{_cards(d, statuses)}
<div class="card"><h3>Coverage</h3>
<p class="muted">One row per workload VPC, one column per endpoint service (zones in the shared services account with the same name count as one service).
Hover a cell for the zone, its endpoint and hub VPC{"" if d.get("coverage_only") else "; click it to list that VPC's rows below"}.</p>
<div class="legend">{legend}</div>
{_matrices(d["rows"], d["zones"], d.get("multi_account", False))}</div>
{"" if d.get("coverage_only") else details}
<footer>Read-only report generated by phz_match. A VPC can't be associated with two PHZs of the same name, so a <b>conflict</b>
(usually the VPC's own endpoint with private DNS enabled) has to be removed before the shared PHZ can be associated.</footer>
</main>
<script>{JS}</script></body></html>
"""
