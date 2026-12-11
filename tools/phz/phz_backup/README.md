# phz_backup

Back up Route 53 private hosted zones and generate the AWS CLI commands that restore them. Part of the
[PHZ suite](../README.md); accounts, credentials and profile derivation work as described there.

Each zone backup holds:

- **Zone:** ID, name and comment.
- **Tags.**
- **Record sets:** every record set exactly as `ListResourceRecordSets` returns it (routing policies, alias
  targets, health check IDs and so on).
- **VPC associations:** region, VPC ID and the VPC's owner account, where known.
- **Pending cross-account authorizations** (`ListVPCAssociationAuthorizations`).

The tool is read-only against AWS. `restore-plan` and `report` work offline from the backup files;
restore scripts are only printed for you to review and run.

Every backup also writes an [HTML report](#html-report) per zone (skip them with `--no-html`).

## Usage

```bash
# Back up every PHZ in the account (or select with --zone / --zone-name / --zone-tag); writes the HTML report too
python tools/phz/phz_backup/phz_backup.py backup --profile hub

# HTML reports (one per zone) of an existing backup
python tools/phz/phz_backup/phz_backup.py report latest

# Emergency: the zone was deleted. Script that recreates it from the newest backup
python tools/phz/phz_backup/phz_backup.py restore-plan latest --zone corp.internal -o corp.restore.sh
bash corp.restore.sh

# The zone still exists but records were lost or damaged: refill it in place
python tools/phz/phz_backup/phz_backup.py restore-plan latest --zone corp.internal \
  --into Z0123456789ABCDEFGHIJ -o corp.refill.sh
```

Each backup writes two copies:

- **Archive:** `backups/phz/<account>/<timestamp>/`, one `<zone-id>_<name>_<timestamp>.json` per zone and a
  `manifest_<timestamp>.json`. Archives never overwrite each other.
- **Current:** `backups/phz/<account>/<zone-id>_<name>.json` and `manifest.json`, overwritten with the
  latest data on every run. A zone's current file is replaced only when that zone is backed up again, so
  after a run with `--zone` the directory still holds the other zones' last backups; `manifest.json` lists
  the latest run only. Current files are written only after the whole archive is, so a failed run leaves
  them as they were. Zones deleted from AWS keep their last current file until you remove it; a zone
  deleted and recreated under the same name gets a new ID and so a second current file. Remove stale
  files before running `restore-plan` against the current directory.

A backup can be named by its directory (an archive directory, or `backups/phz/<account>` for the current
copies), by one zone file, or as `latest` / `previous` (the newest archives; add `--account` when the root
holds backups of several accounts). The root is `./backups/phz`, or `--backup-dir` / `VPCE_BACKUP_DIR`.

Keep copies somewhere other than the account they protect (the backup files are plain JSON, safe to put
in an S3 bucket or a repository; they hold no secrets).

## HTML report

One self-contained page per zone (no external resources, dark/light toggle) with:

- **Summary cards:** record sets, VPC associations, cross-account associations, unknown VPC owners
  (highlighted when any) and pending authorizations.
- **The zone:** account, comment and tags; VPC associations with owner account, marked same account,
  cross-account or unknown owner; pending authorizations; every record set with type, TTL, value (alias
  targets shown as such) and routing (set ID, weight, latency region, failover, geolocation, multivalue,
  health check), with a filter box; and the zone's **restore script** (the same one `restore-plan` writes
  for that zone) with Copy and Download buttons. Nothing runs from the page.

`backup` writes each zone's report to `reports/<account>/phz-backup_<zone-id>.html`, overwritten on every
run, with a timestamped copy in `reports/<YYYY-MM-DD>/<account>/phz-backup_<zone-id>_<HHMMSS>.html`. The
root is `--reports-dir` or `VPCE_REPORTS_DIR`. `report BACKUP` writes the same reports for any backup;
`--out FILE` writes one zone's report (select it with `--zone`).

The report embeds every record, so treat it like the backup itself: keep it with the backups, outside
the account it protects, for when the console isn't an option.

## The restore script

`restore-plan` writes a bash script that needs only bash, sed and the AWS CLI v2. For each zone, in order:

1. **Create the zone** with `create-hosted-zone`, using a VPC from the backup that the PHZ account owns
   (Route 53 needs one at creation). The new zone ID is captured and used by every later command. If no
   VPC in the backup is known to be owned by the PHZ account, the script stops until you set
   `CREATE_VPC_ID_<ZONE>` / `CREATE_VPC_REGION_<ZONE>`, and ends with a commented command to remove that
   VPC again. With `--into ZONE_ID` this step is skipped and the existing zone is used.
2. **Tags** with `change-tags-for-resource`.
3. **Record sets** with `change-resource-record-sets` (`UPSERT`), in batches well inside the API limits.
   The apex SOA and NS records come with the new zone and are skipped. Aliases that point into the zone
   itself are rewritten to the new zone ID and created after their targets. Records made by a traffic
   policy instance are listed as comments; recreate the instance instead. Health checks are separate
   resources: the script lists the IDs the records need.
4. **VPC associations**, after the records, so a VPC never sees a half-filled zone. Same-account VPCs are
   associated directly. Cross-account VPCs get the full handshake: the PHZ owner authorizes, the VPC owner
   associates, the PHZ owner deletes the authorization. Pending authorizations from the backup are
   recreated.
5. **Check:** prints the zone's record set and VPC counts next to the backup's.

Profiles are variables at the top of the script: `PHZ_PROFILE` for the PHZ owner and `PROFILE_<account>`
for each VPC owner account. Each defaults to the profile in `~/.aws/config` that maps to the account
(`sso_account_id`, `aws_account_id` or the account in `role_arn`) and ends in **`-adm`**. Change the
suffix with `--profile-suffix=-ops` (or `VPCE_PRIV_PROFILE_SUFFIX`), or name the profile for an account with
`--cli-profile ACCOUNT=PROFILE` (repeatable; `--cli-phz-profile` still sets the PHZ one). An account with no
match, or several, is left empty and warned about: its commands use the default credential chain. Export a
variable to override it when running the script. A VPC whose owner was unknown at backup time gets a
`PROFILE_VPC_<ID>` variable that must be set before the script runs. The same applies to the scripts in
the HTML reports.

With `--into`, records are upserted, so records added since the backup are kept, and association commands
that fail (usually because the VPC is still associated) print a note instead of stopping the script.

### VPC owners

`GetHostedZone` doesn't say which account owns each associated VPC, and a cross-account VPC needs the
authorization handshake. `backup` takes owners from the local VPC owner map (filled by
[`ou_vpcs`](../../ou_vpcs/) and [`phz_review`](../phz_review/)), then from `DescribeVpcs` in the PHZ
account, which sees its own VPCs and VPCs shared with it. The summary shows how many stayed unknown. Run
`ou_vpcs` for the OUs involved first to resolve them all.

## Options

| Command | Option | Meaning |
|---|---|---|
| `backup` | `--zone`, `--zone-name`, `--zone-tag`, `--exclude-zone-tag` | Select zones (default: every PHZ in the account) |
| | `--no-authorizations` | Don't read pending authorizations |
| | `--owner-cache FILE`, `--no-owner-cache` | VPC owner map location, or don't use it |
| | `--backup-dir DIR` | Backups root |
| | `--json` | Print the summary (and archive, current and report paths) as JSON |
| | `--no-html` | Don't write the HTML reports |
| | `--reports-dir DIR` | HTML report root |
| `restore-plan` | `BACKUP` | Backup directory, zone file, `latest` or `previous` |
| | `--zone ID\|NAME` | Only these zones (default: every zone in the backup) |
| | `--into ZONE_ID` | Refill an existing zone instead of creating one (one zone only) |
| | `--account` | With `latest` / `previous`: whose backups |
| | `--cli-phz-profile` | Default `PHZ_PROFILE` in the script |
| all | `--profile-suffix=SUFFIX` | Profile suffix matched per account in `~/.aws/config` (default `-adm`) |
| | `--cli-profile ACCOUNT=PROFILE` | Profile for one account, instead of suffix matching |
| | `-o FILE` | Write the script to FILE (mode 0700) |
| `report` | `BACKUP`, `--zone`, `--account` | As for `restore-plan` |
| | `--reports-dir DIR` / `-o FILE` | Where to write the reports (`-o`: one zone only) |

Exit codes: 0 ok, 1 AWS error, 2 bad input.

## IAM permissions

`backup`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "route53:ListHostedZones",
        "route53:GetHostedZone",
        "route53:ListResourceRecordSets",
        "route53:ListTagsForResources",
        "route53:ListVPCAssociationAuthorizations",
        "ec2:DescribeVpcs",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

Running a restore script needs, in the PHZ account, `route53:CreateHostedZone`,
`route53:ChangeTagsForResource`, `route53:ChangeResourceRecordSets`,
`route53:AssociateVPCWithHostedZone`, `route53:CreateVPCAssociationAuthorization`,
`route53:DeleteVPCAssociationAuthorization`, `route53:ListResourceRecordSets`, `route53:GetHostedZone` and
`ec2:DescribeVpcs`; in each VPC owner account, `route53:AssociateVPCWithHostedZone` and `ec2:DescribeVpcs`.
