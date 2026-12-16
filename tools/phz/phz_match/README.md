# phz_match

Maps the VPCs in a **workload account** to the **shared VPC endpoints** in a shared services account, through the Route 53 private hosted zones that front those endpoints. Read-only.

The pattern it checks: a hub VPC in the shared services account hosts interface endpoints with private DNS turned off. For each service there is a private hosted zone named after the service's DNS name (for example `ssm.us-east-1.amazonaws.com`), holding an alias or CNAME record that points at the endpoint. A workload VPC uses the shared endpoint once it is associated with that PHZ.

You give it a profile for each side. It reads:

- **PHZ account** (`--phz-profile`): every private zone with at least one record pointing at a VPC endpoint (`*.vpce.amazonaws.com`). The other zones are ignored. It also reads each zone's VPC associations and pending cross-account authorizations, and looks up the endpoints to find the hub VPC.
- **VPC account** (`--vpc-profile`): every VPC the account **owns** in the selected Regions (VPCs shared to it through RAM are skipped, because only the owner can associate them), and the zones each VPC is already associated with, from any owner (`ListHostedZonesByVPC`).

It then builds the map: one row per workload VPC and endpoint **service**, meaning a zone name such as `ssm.us-east-1.amazonaws.com`. Zones in the shared services account that share a name (one for prod, one for non-prod, one per Region hub, …) are alternatives for the same service, and a VPC can use only one of them. A service is listed for a VPC when the VPC is associated with or authorized for one of its zones (in any Region), or when one of its zones has an endpoint in the VPC's Region (`--any-region`: every Region).

Each row shows the zone the VPC uses (or would use), that zone's VPC endpoints, and the hub VPC each endpoint lives in (`vpce-… → vpc-… (Name)`), plus a status:

| Status | Meaning |
|---|---|
| `associated` | The VPC is associated with one of the service's zones and resolves the service through that zone's endpoint. Also used when the zone is a shared services zone left out by `--zone` / `--zone-tag` (the note says so) |
| `authorized` | One of the service's zones has authorized the VPC; the VPC owner still has to associate it. If several have, none is proposed and the note lists them |
| `missing` | The VPC uses none of the service's zones. When exactly one zone fits (its endpoint is in the VPC's Region, or it's the only zone of that name), that zone is proposed. Otherwise the note lists the candidate zones and their hub VPCs, and the choice (prod or non-prod, say) is left to you |
| `conflict` | The VPC is already associated with a zone of that name from **outside** the shared services account, so Route 53 will refuse the association (`ConflictingDomainExists`). Usually the VPC has its own interface endpoint with private DNS enabled (zone owned by `vpce.amazonaws.com`); the note names the zone and its owner |
| `no-coverage` | No endpoint service applies to the VPC (one row per VPC) |

VPCs that host the shared endpoints are left out, which matters when both sides are the same account.

Several workload accounts and Regions can be mapped in one run: repeat `--vpc-profile` (one per workload account) and `--region` (or comma-separate them). Every VPC-account profile is read in every Region, against the same shared services account.

## Usage

```bash
python phz_match.py --vpc-profile workload --phz-profile shared-services [options]
```

Accounts and credentials work as in the rest of the suite (see the [suite README](../README.md#accounts-and-credentials)): instead of profiles you can pass `--vpc-account` / `--phz-account` and let the tool derive each account's profile, or use `--role-name`.

### Options

| Flag | Description |
|---|---|
| `--vpc-profile` / `--phz-profile` | Credentials for the workload (VPC) account and the shared services (PHZ) account. `--vpc-profile` is repeatable / comma-separated: one per workload account (env `VPCE_VPC_PROFILE`). With several, `--account` / `--vpc-account` and `--cli-vpc-profile` are refused, each profile's own account is used, and a profile that resolves to an account already read is skipped with a warning |
| `--region REGION` | Regions to read VPCs from (repeatable / comma-separated; default `AWS_REGION` or `us-east-1`) |
| `--zone ID\|ARN`, `--zone-name GLOB`, `--zone-tag K=V`, `--exclude-zone-tag K=V` | Limit the PHZs considered. Default: every private zone in the PHZ account. With hundreds of zones, `--zone-name '*.amazonaws.com'` cuts the number of Route 53 calls |
| `--vpc-region REGION` | Regions to read VPCs from, overriding `--region` (repeatable / comma-separated) |
| `--vpc ID`, `--vpc-tag K=V`, `--exclude-vpc-tag K=V` | Limit the workload VPCs. With `--vpc`, each ID is searched for only until its owner account is found: the remaining Regions and `--vpc-profile` accounts are skipped once every ID is found |
| `--any-region` | List every endpoint service for every VPC, not only those with an endpoint in the VPC's Region. Cross-Region association works when routing to the hub exists; JSON/CSV show the endpoint's Region (`endpoint_region`) |
| `--status S[,S]` | Only show these statuses, e.g. `--status missing,conflict`. Ignored by `-o html`, which holds every row and filters in the page |
| `-o table\|json\|csv\|html`, `--json` | Output format. The table adds a `VPC_ACCOUNT` column when several workload accounts are read. Table rows that aren't `associated` are highlighted on a terminal (`NO_COLOR` turns this off). JSON/CSV add the VPC account and endpoint IDs. `html` writes a report file, see [HTML report](#html-report) |
| `-o coverage` | Print only the coverage grids on the terminal: one per Region, a row per workload VPC (with its account when several are read), a column per endpoint service, each cell `✓` associated, `auth` authorized, `—` missing, `!` conflict, `·` not applicable. Colored on a terminal (`NO_COLOR` turns this off). `--status` doesn't apply |
| `--coverage-only` | html: write only the summary cards and coverage grids, without the VPC → endpoint map, zone list and script. Saved as `phz-match-coverage_<phz account>.html` (same directories), so it never replaces the full report |
| `--out FILE` / `--reports-dir DIR` | html: where the report goes (see below; `--reports-dir` env `VPCE_REPORTS_DIR`) |
| `--plan FILE` | Write an AWS CLI script (same format as [`phz_assoc`](../phz_assoc/README.md)) that associates every `authorized` row and every `missing` row with a single proposed zone, including the cross-account authorization steps. `conflict` rows and `missing` rows with several candidate zones are listed as `# SKIP` comments with the reason; narrow the zones with `--zone` / `--zone-tag` (for example `--zone-tag Environment=nonprod`) to get commands for them |
| `--keep-authorization` | `--plan`: don't delete the cross-account authorizations after associating |
| `--cli-vpc-profile` / `--cli-phz-profile` | `--plan`: profile names written into the commands. Default: `--vpc-profile` / `--phz-profile`, or `--profile` when no role is assumed. With several `--vpc-profile`, each account's commands use its own `--vpc-profile` (`--cli-vpc-profile` is refused). Derived profiles are never written into the script |

The tool never changes anything. `--plan` only writes the commands for you to review and run.

### Example

```bash
python phz_match.py --vpc-profile workload --phz-profile shared-services \
  --vpc-region us-east-1 --plan workload.plan.sh
```

```
VPC_REGION  VPC_ID                 VPC_NAME  ZONE_NAME                    ZONE_ID         STATUS      ENDPOINTS                                                       NOTE
----------  ---------------------  --------  ---------------------------  --------------  ----------  --------------------------------------------------------------  --------------------------------------------------------------------------------------------------------------------------------------------------------
us-east-1   vpc-0123456789abcdef0  app-prod  kms.us-east-1.amazonaws.com                  conflict                                                                    VPC has its own endpoint with private DNS for kms.us-east-1.amazonaws.com (zone Z0LOCALKMS0005)
us-east-1   vpc-0123456789abcdef0  app-prod  ssm.us-east-1.amazonaws.com  Z0PRODSSM00001  associated  vpce-0aaa1111bbbb2222c → vpc-0a1b2c3d4e5f60718 (shr-prod-endp)
us-east-1   vpc-0123456789abcdef0  app-prod  sts.us-east-1.amazonaws.com  Z0PRODSTS00004  missing     vpce-0ccc7777dddd8888e → vpc-0a1b2c3d4e5f60718 (shr-prod-endp)
us-east-1   vpc-0fedcba9876543210  app-dev   ssm.us-east-1.amazonaws.com                  missing                                                                     2 candidate zones, choose one: Z0NPSSM0000002 (hub vpc-0f1e2d3c4b5a69788 (shr-nonprod-endp)); Z0PRODSSM00001 (hub vpc-0a1b2c3d4e5f60718 (shr-prod-endp))
us-east-1   vpc-0fedcba9876543210  app-dev   sts.us-east-1.amazonaws.com  Z0PRODSTS00004  authorized  vpce-0ccc7777dddd8888e → vpc-0a1b2c3d4e5f60718 (shr-prod-endp)  authorization exists; VPC owner must associate
```

## HTML report

`-o html` writes a self-contained report (no external resources, dark/light toggle, same look as the `phz_review` report) and prints its path:

- **summary cards**: workload VPCs, endpoint PHZs and a count per status
- **coverage**: one matrix per Region, a row per workload VPC and a column per endpoint service (`ssm`, `sts`, `ecr.api`, …), each cell colored by status. Hover a cell for the zone, endpoint and hub VPC; click it to list that VPC's rows
- **VPC → endpoint map**: every row with its zone, endpoint and hub VPC, sortable, with a status filter and search
- **endpoint PHZs**: each zone with its Region, endpoints, hub VPC and association / authorization counts
- **association script**: the same script `--plan` writes, with Copy and Download buttons. Nothing runs from the page

`--coverage-only` keeps just the summary cards and the coverage matrices. For the same grids on the terminal, use `-o coverage`:

```
us-east-1
VPC                             ssm   sts
------------------------------  ----  ----
app-dev vpc-0fedcba9876543210   —     auth
app-prod vpc-0123456789abcdef0  ✓     —

✓ associated  auth authorized  — missing  ! conflict  · not applicable
```

The report is written to `reports/<vpc account>/phz-match_<phz account>.html` (overwritten each run), with a timestamped copy in `reports/<YYYY-MM-DD>/<vpc account>/`. With several workload accounts the directory is the sorted accounts joined by `+` (`111111111111+222222222222`), and the report adds the account to the coverage rows and the map. `--out FILE` writes it to FILE instead, with the timestamped copy next to it. Files are owner-only (`0600`).

```bash
python phz_match.py --vpc-profile workload --phz-profile shared-services --vpc-region us-east-1,us-west-2 -o html

# several workload accounts and Regions in one report
python phz_match.py --phz-profile shared-services \
  --vpc-profile app-prod --vpc-profile app-dev --region us-east-1 --region us-west-2 -o html
```

To resolve a `conflict` caused by a local endpoint, turn off private DNS on that endpoint (or delete it) before associating the shared PHZ.

## IAM permissions

| Account | Actions |
|---|---|
| PHZ (shared services) | `route53:ListHostedZones`, `route53:GetHostedZone`, `route53:ListResourceRecordSets`, `route53:ListVPCAssociationAuthorizations`, `route53:ListTagsForResources` (with `--zone-tag` / `--exclude-zone-tag`), `ec2:DescribeVpcEndpoints`, `sts:GetCallerIdentity` |
| VPC (workload) | `ec2:DescribeVpcs`, `route53:ListHostedZonesByVPC`, `sts:GetCallerIdentity` |

If the PHZ account can't see an endpoint (for example it lives in a third, network account), the tool still matches on the zone records; it just can't tell which VPC is the hub, so that VPC is not excluded automatically.

## Related

- [`vpce_list --with-phz`](../../vpce/vpce_list/README.md) starts from the endpoints instead and lists the PHZs that match each one.
- [`phz_review by-vpc`](../phz_review/README.md) lists every PHZ a VPC is associated with.
