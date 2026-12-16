"""phz_match: alias parsing and matching (pure), plan generation, and a moto smoke test."""
import json

import boto3
import pytest
from moto import mock_aws

from conftest import load_tool

pm = load_tool("phz_match")

HUB_ACCT = "222222222222"
WL_ACCT = "111111111111"


# --------------------------------------------------------------------------- parse_vpce_target


@pytest.mark.parametrize(
    "name,expected",
    [
        ("vpce-0123456789abcdef0-abcdefgh.ssm.us-east-1.vpce.amazonaws.com", ("vpce-0123456789abcdef0", "us-east-1")),
        ("VPCE-0123456789ABCDEF0-ABCDEFGH.SSM.US-EAST-1.VPCE.AMAZONAWS.COM.", ("vpce-0123456789abcdef0", "us-east-1")),
        ("*.vpce-0123456789abcdef0-abcdefgh.s3.us-west-2.vpce.amazonaws.com", ("vpce-0123456789abcdef0", "us-west-2")),
        ("vpce-0123456789abcdef0-abcdefgh-us-east-1a.ecr.dkr.us-east-1.vpce.amazonaws.com", ("vpce-0123456789abcdef0", "us-east-1")),
        ("vpce-01234567-abcdefgh.sts.us-gov-west-1.vpce.amazonaws.com", ("vpce-01234567", "us-gov-west-1")),
        ("vpce-0123456789abcdef0-abcdefgh.ssm.cn-north-1.vpce.amazonaws.com.cn", ("vpce-0123456789abcdef0", "cn-north-1")),
    ],
)
def test_parse_vpce_target(name, expected):
    assert pm.parse_vpce_target(name) == expected


@pytest.mark.parametrize(
    "name",
    [
        "ssm.us-east-1.amazonaws.com",
        "internal-lb-123.us-east-1.elb.amazonaws.com",
        "vpce-0123456789abcdef0-abcdefgh.ssm.us-east-1.vpce.amazonaws.com.evil.example",
        "foo-0123.ssm.us-east-1.vpce.amazonaws.com",
        "vpce.amazonaws.com",
    ],
)
def test_parse_vpce_target_rejects(name):
    assert pm.parse_vpce_target(name) is None


def test_record_targets():
    assert pm.record_targets({"Type": "A", "AliasTarget": {"DNSName": "x."}}) == ["x."]
    assert pm.record_targets({"Type": "CNAME", "ResourceRecords": [{"Value": "y"}]}) == ["y"]
    assert pm.record_targets({"Type": "TXT", "ResourceRecords": [{"Value": "z"}]}) == []


# --------------------------------------------------------------------------- match


def ez(zid, name, region="us-east-1", associated=(), authorized=(), hub=("vpc-hub",)):
    return pm.EndpointZone(zid, name, {f"vpce-{zid.lower()}": region}, set(associated), set(authorized), set(hub))


def wv(vid, region="us-east-1", zones=()):
    return pm.WorkloadVpc(vid, region, WL_ACCT, name=vid, zones=list(zones))


def by_pair(rows):
    return {(r["vpc_id"], r["zone_name"]): r for r in rows}


SSM, STS, KMS, LOGS = (f"{s}.us-east-1.amazonaws.com" for s in ("ssm", "sts", "kms", "logs"))


def test_match_statuses():
    zones = [
        ez("ZSSM", "ssm.us-east-1.amazonaws.com", associated=[("us-east-1", "vpc-a")]),
        ez("ZSTS", "sts.us-east-1.amazonaws.com", authorized=[("us-east-1", "vpc-a")]),
        ez("ZKMS", "kms.us-east-1.amazonaws.com"),
        ez("ZLOGS", "logs.us-east-1.amazonaws.com"),
    ]
    own = [
        {"zone_id": "ZLOCAL", "zone_name": "kms.us-east-1.amazonaws.com", "zone_owner": "vpce.amazonaws.com"},
        {"zone_id": "ZOTHER", "zone_name": "logs.us-east-1.amazonaws.com", "zone_owner": "333333333333"},
        {"zone_id": "ZSSM", "zone_name": "ssm.us-east-1.amazonaws.com", "zone_owner": HUB_ACCT},
    ]
    rows = by_pair(pm.match([wv("vpc-a", zones=own)], zones))
    assert (rows[("vpc-a", SSM)]["status"], rows[("vpc-a", SSM)]["zone_id"]) == ("associated", "ZSSM")
    assert rows[("vpc-a", SSM)]["endpoints"] == ["vpce-zssm → ?"]
    assert (rows[("vpc-a", STS)]["status"], rows[("vpc-a", STS)]["zone_id"]) == ("authorized", "ZSTS")
    assert rows[("vpc-a", KMS)]["status"] == "conflict"
    assert "own endpoint with private DNS" in rows[("vpc-a", KMS)]["note"]
    assert rows[("vpc-a", LOGS)]["status"] == "conflict"
    assert "333333333333" in rows[("vpc-a", LOGS)]["note"]


def test_match_same_name_group_prod_nonprod():
    """Same-name zones in the PHZ account are alternatives (prod / non-prod), not conflicts."""
    prod = ez("ZPROD", SSM, associated=[("us-east-1", "vpc-a")], hub=("vpc-hubp",))
    nonprod = ez("ZNP", SSM, hub=("vpc-hubn",))
    nonprod.hubs = {"vpce-znp": "vpc-hubn (shr-nonprod)"}
    own = [{"zone_id": "ZPROD", "zone_name": SSM, "zone_owner": HUB_ACCT}]
    rows = pm.match([wv("vpc-a", zones=own), wv("vpc-b")], [prod, nonprod])
    assert len(rows) == 2
    a, b = by_pair(rows)[("vpc-a", SSM)], by_pair(rows)[("vpc-b", SSM)]
    assert (a["status"], a["zone_id"]) == ("associated", "ZPROD")
    assert (b["status"], b["zone_id"]) == ("missing", "")  # two candidates: don't guess
    assert "2 candidate zones" in b["note"] and "ZNP (hub vpc-hubn (shr-nonprod))" in b["note"]
    steps = pm.build_plan(rows, [prod, nonprod], HUB_ACCT)
    assert [s.skipped.split(":")[0] for s in steps] == ["no single zone"]


def test_match_several_authorizations_not_guessed():
    zones = [ez("ZPROD", SSM, authorized=[("us-east-1", "vpc-a")]), ez("ZNP", SSM, authorized=[("us-east-1", "vpc-a")])]
    rows = pm.match([wv("vpc-a")], zones)
    assert [(r["status"], r["zone_id"]) for r in rows] == [("authorized", "")]
    assert "2 zones have authorized" in rows[0]["note"]
    assert all(s.skipped for s in pm.build_plan(rows, zones, HUB_ACCT))


def test_match_unselected_shared_zone_is_not_conflict():
    """A same-name zone of the shared services account left out by --zone-tag counts as associated, not conflict."""
    zones = [ez("ZNP", SSM)]
    used = [{"zone_id": "ZPROD", "zone_name": SSM, "zone_owner": HUB_ACCT}]
    rows = pm.match([wv("vpc-a", zones=used)], zones, phz_account=HUB_ACCT)
    assert [(r["status"], r["zone_id"]) for r in rows] == [("associated", "ZPROD")]
    assert "isn't in the selection" in rows[0]["note"]
    other = [{"zone_id": "ZX", "zone_name": SSM, "zone_owner": "333333333333"}]
    assert pm.match([wv("vpc-a", zones=other)], zones, phz_account=HUB_ACCT)[0]["status"] == "conflict"


def test_match_association_in_other_region_counts():
    z = ez("ZE", SSM, associated=[("us-west-2", "vpc-w")])
    rows = pm.match([wv("vpc-w", "us-west-2")], [z])
    assert [(r["zone_name"], r["status"], r["endpoint_region"]) for r in rows] == [(SSM, "associated", "us-east-1")]


def test_match_missing_single_candidate_by_region():
    e, w = ez("ZE", "corp.vpce.example"), ez("ZW", "corp.vpce.example", region="us-west-2")
    rows = pm.match([wv("vpc-a")], [e, w])
    assert [(r["status"], r["zone_id"]) for r in rows] == [("missing", "ZE")]


def test_match_region_hub_and_no_coverage():
    zones = [ez("ZE", "ssm.us-east-1.amazonaws.com"), ez("ZW", "ssm.us-west-2.amazonaws.com", region="us-west-2")]
    vpcs = [wv("vpc-hub"), wv("vpc-e"), wv("vpc-w", "us-west-2"), wv("vpc-eu", "eu-west-1")]
    rows = pm.match(vpcs, zones)
    assert {(r["vpc_id"], r["zone_id"], r["status"]) for r in rows} == {
        ("vpc-e", "ZE", "missing"),
        ("vpc-w", "ZW", "missing"),
        ("vpc-eu", "", "no-coverage"),
    }
    anyr = by_pair(pm.match([wv("vpc-eu", "eu-west-1")], zones, any_region=True))
    assert {(k, r["zone_id"]) for k, r in anyr.items()} == {
        (("vpc-eu", SSM), "ZE"), (("vpc-eu", "ssm.us-west-2.amazonaws.com"), "ZW")}
    assert anyr[("vpc-eu", SSM)]["endpoint_region"] == "us-east-1"


# --------------------------------------------------------------------------- plan


def test_build_plan_cross_account():
    zones = [
        ez("ZSSM", "ssm.us-east-1.amazonaws.com"),
        ez("ZSTS", "sts.us-east-1.amazonaws.com", authorized=[("us-east-1", "vpc-a")]),
        ez("ZKMS", "kms.us-east-1.amazonaws.com"),
        ez("ZOK", "ec2.us-east-1.amazonaws.com", associated=[("us-east-1", "vpc-a")]),
    ]
    own = [{"zone_id": "ZLOCAL", "zone_name": "kms.us-east-1.amazonaws.com", "zone_owner": "vpce.amazonaws.com"}]
    rows = pm.match([wv("vpc-a", zones=own)], zones)
    steps = pm.build_plan(rows, zones, HUB_ACCT)
    active = [(s.action, s.zone_id) for s in steps if not s.skipped]
    assert active == [
        ("create-vpc-association-authorization", "ZSSM"),
        ("associate-vpc-with-hosted-zone", "ZSSM"),
        ("associate-vpc-with-hosted-zone", "ZSTS"),
        ("delete-vpc-association-authorization", "ZSSM"),
        ("delete-vpc-association-authorization", "ZSTS"),
    ]
    skipped = {(s.zone_id, s.skipped.split(":")[0]) for s in steps if s.skipped}
    assert ("?", "conflict") in skipped
    assert ("ZSTS", "authorization already exists") in skipped
    assert all(s.zone_id != "ZOK" for s in steps)


def test_plan_script():
    zones = [ez("ZSSM", "ssm.us-east-1.amazonaws.com")]
    steps = pm.build_plan(pm.match([wv("vpc-a")], zones), zones, HUB_ACCT)
    text = pm.plan_script(steps, HUB_ACCT, "wl", "hub")
    assert "generated by phz_match.py" in text
    assert "associate-vpc-with-hosted-zone --hosted-zone-id ZSSM --vpc VPCRegion=us-east-1,VPCId=vpc-a --profile wl" in text
    assert "create-vpc-association-authorization --hosted-zone-id ZSSM" in text and "--profile hub" in text


def test_bad_status_rejected():
    with pytest.raises(ValueError):
        pm.parse_statuses(["missing,bogus"])
    assert pm.parse_statuses(["Missing", "conflict"]) == {"missing", "conflict"}


# --------------------------------------------------------------------------- moto smoke (single account)


@pytest.fixture
def env(monkeypatch):
    # moto does not implement ListVPCAssociationAuthorizations
    monkeypatch.setattr(pm, "list_authorizations", lambda route53, zone_id: [])
    with mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        hub = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        spoke = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
        ec2.create_tags(Resources=[spoke], Tags=[{"Key": "Name", "Value": "spoke"}])
        ec2.create_tags(Resources=[hub], Tags=[{"Key": "Name", "Value": "hub-vpc"}])
        vpce = ec2.create_vpc_endpoint(VpcId=hub, ServiceName="com.amazonaws.us-east-1.ssm", VpcEndpointType="Interface")[
            "VpcEndpoint"
        ]["VpcEndpointId"]
        r53 = boto3.client("route53", region_name="us-east-1")

        def zone(name, ref):
            return r53.create_hosted_zone(
                Name=name, CallerReference=ref, VPC={"VPCRegion": "us-east-1", "VPCId": hub},
                HostedZoneConfig={"PrivateZone": True},
            )["HostedZone"]["Id"].rsplit("/", 1)[-1]

        ssm = zone("ssm.us-east-1.amazonaws.com", "z1")
        plain = zone("corp.internal", "z2")
        r53.change_resource_record_sets(
            HostedZoneId=ssm,
            ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": {
                "Name": "ssm.us-east-1.amazonaws.com", "Type": "A",
                "AliasTarget": {"HostedZoneId": "Z7HUB22UULQXV", "EvaluateTargetHealth": False,
                                "DNSName": f"{vpce}-abcdefgh.ssm.us-east-1.vpce.amazonaws.com"},
            }}]},
        )
        yield {"vpce": vpce, "hub": hub, "spoke": spoke, "ssm": ssm, "plain": plain, "r53": r53}


def test_moto_end_to_end(env, capsys, tmp_path):
    plan = tmp_path / "plan.sh"
    assert pm.main(["--json", "-q", "--plan", str(plan)]) == 0
    rows = json.loads(capsys.readouterr().out)
    got = {r["vpc_id"]: (r["zone_id"], r["status"], r["vpc_name"]) for r in rows}
    assert got[env["spoke"]] == (env["ssm"], "missing", "spoke")
    assert env["hub"] not in got  # hosts the endpoint
    spoke_row = next(r for r in rows if r["vpc_id"] == env["spoke"])
    assert spoke_row["endpoints"] == [f"{env['vpce']} → {env['hub']} (hub-vpc)"]
    assert len(rows) == 2  # spoke + moto's default VPC; corp.internal has no endpoint records
    text = plan.read_text()
    assert f"associate-vpc-with-hosted-zone --hosted-zone-id {env['ssm']}" in text
    assert "create-vpc-association-authorization" not in text  # same account

    env["r53"].associate_vpc_with_hosted_zone(HostedZoneId=env["ssm"], VPC={"VPCRegion": "us-east-1", "VPCId": env["spoke"]})
    assert pm.main(["--json", "-q", "--status", "missing", "--vpc-tag", "Name=spoke"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert pm.main(["--json", "-q", "--vpc", env["spoke"]]) == 0
    assert [r["status"] for r in json.loads(capsys.readouterr().out)] == ["associated"]


def test_moto_no_endpoint_zones(env, capsys):
    assert pm.main(["-q", "--zone-name", "corp.internal"]) == 2


def test_bad_region_rejected(capsys):
    assert pm.main(["-q", "--vpc-region", "us-east-1,nowhere"]) == 2


# --------------------------------------------------------------------------- HTML


def test_service_label():
    from pm_html import service_label

    assert service_label("ssm.us-east-1.amazonaws.com") == "ssm"
    assert service_label("dkr.ecr.us-gov-west-1.amazonaws.com") == "dkr.ecr"
    assert service_label("api.ecr.cn-north-1.amazonaws.com.cn") == "api.ecr"
    assert service_label("corp.vpce.example") == "corp.vpce.example"


def test_render_html_escapes_and_lays_out():
    from pm_html import render_html

    zones = [ez("ZSSM", "ssm.us-east-1.amazonaws.com"), ez("ZKMS", "kms.us-east-1.amazonaws.com", associated=[("us-east-1", "vpc-a")])]
    vpcs = [wv("vpc-a"), wv("vpc-eu", "eu-west-1")]
    vpcs[0].name = "<script>alert(1)</script>"
    rows = pm.match(vpcs, zones)
    page = render_html({
        "vpc_account": WL_ACCT, "phz_account": HUB_ACCT, "regions": ["us-east-1", "eu-west-1"], "generated_at": "now",
        "rows": rows, "zones": [pm.zone_record(z) for z in zones], "script": "aws route53 x </pre><b>", "active_steps": 2,
        "script_name": "p.sh",
    }, pm.STATUSES)
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)" in page
    assert "</pre><b>" not in page
    assert '<th title="ssm"><span>ssm</span></th>' in page and '<th title="kms"><span>kms</span></th>' in page
    assert 'data-status="missing"' in page and 'data-status="associated"' in page and 'data-status="no-coverage"' in page
    assert "No endpoint PHZ for eu-west-1" in page
    assert 'id="copy"' in page


def test_moto_html_report(env, capsys, tmp_path):
    reports = tmp_path / "reports"
    assert pm.main(["-q", "-o", "html", "--reports-dir", str(reports)]) == 0
    path = capsys.readouterr().out.strip()
    acct = "123456789012"
    assert path == str(reports / acct / f"phz-match_{acct}.html")
    page = (reports / acct / f"phz-match_{acct}.html").read_text()
    assert env["spoke"] in page and env["ssm"] in page
    assert f"associate-vpc-with-hosted-zone --hosted-zone-id {env['ssm']}" in page
    copies = list(reports.glob(f"*/{acct}/phz-match_{acct}_*.html"))
    assert len(copies) == 1
    import os, stat
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

    out = tmp_path / "x" / "r.html"
    assert pm.main(["-q", "-o", "html", "--out", str(out)]) == 0
    assert out.exists() and len(list(out.parent.glob("r_*.html"))) == 1


def test_html_matrix_any_region_columns_and_empty():
    from pm_html import _matrices

    zones = [ez("ZE", "ssm.us-east-1.amazonaws.com", associated=[("us-east-1", "vpc-a")]),
             ez("ZW", "ssm.us-west-2.amazonaws.com", region="us-west-2")]
    rows = pm.match([wv("vpc-a")], zones, any_region=True)
    html = _matrices(rows, [pm.zone_record(z) for z in zones])
    assert '<th title="ssm"><span>ssm</span></th>' in html
    assert '<th title="ssm (us-west-2)">' in html
    assert _matrices([], []) == '<p class="muted">No workload VPCs selected.</p>'


# --------------------------------------------------------------------------- several workload accounts / Regions


OTHER_ACCT = "111111111111"


@pytest.fixture
def two_accounts(env, tmp_path):
    """Profile wl-a is moto's default account; wl-b holds assumed-role credentials for OTHER_ACCT."""
    creds = boto3.client("sts", region_name="us-east-1").assume_role(
        RoleArn=f"arn:aws:iam::{OTHER_ACCT}:role/wl", RoleSessionName="test")["Credentials"]
    (tmp_path / "aws_credentials").write_text(
        "[wl-a]\naws_access_key_id = testing\naws_secret_access_key = testing\n"
        f"[wl-b]\naws_access_key_id = {creds['AccessKeyId']}\naws_secret_access_key = {creds['SecretAccessKey']}\n"
        f"aws_session_token = {creds['SessionToken']}\n"
    )
    b = boto3.Session(profile_name="wl-b", region_name="us-east-1")
    assert b.client("sts").get_caller_identity()["Account"] == OTHER_ACCT
    vpc_b = b.client("ec2").create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
    vpc_w = b.client("ec2", region_name="us-west-2").create_vpc(CidrBlock="10.8.0.0/16")["Vpc"]["VpcId"]
    return {**env, "vpc_b": vpc_b, "vpc_w": vpc_w}


def test_moto_several_vpc_profiles_and_regions(two_accounts, capsys, tmp_path):
    e = two_accounts
    plan = tmp_path / "plan.sh"
    argv = ["--json", "-q", "--phz-profile", "wl-a", "--vpc-profile", "wl-a", "--vpc-profile", "wl-b",
            "--region", "us-east-1", "--region", "us-west-2", "--plan", str(plan)]
    assert pm.main(argv) == 0
    rows = json.loads(capsys.readouterr().out)
    got = {r["vpc_id"]: (r["vpc_account"], r["vpc_region"], r["status"]) for r in rows}
    assert got[e["spoke"]] == ("123456789012", "us-east-1", "missing")
    assert got[e["vpc_b"]] == (OTHER_ACCT, "us-east-1", "missing")
    assert got[e["vpc_w"]] == (OTHER_ACCT, "us-west-2", "no-coverage")
    text = plan.read_text()
    assert f"create-vpc-association-authorization --hosted-zone-id {e['ssm']} --vpc VPCRegion=us-east-1,VPCId={e['vpc_b']}" in text
    assert f"associate-vpc-with-hosted-zone --hosted-zone-id {e['ssm']} --vpc VPCRegion=us-east-1,VPCId={e['vpc_b']} --profile wl-b" in text
    assert f"associate-vpc-with-hosted-zone --hosted-zone-id {e['ssm']} --vpc VPCRegion=us-east-1,VPCId={e['spoke']} --profile wl-a" in text

    assert pm.main(["-q", "--phz-profile", "wl-a", "--vpc-profile", "wl-a,wl-b", "--region", "us-east-1,us-west-2"]) == 0
    assert "VPC_ACCOUNT" in capsys.readouterr().out  # table shows the account with several


def test_moto_several_vpc_profiles_html(two_accounts, capsys, tmp_path):
    reports = tmp_path / "reports"
    assert pm.main(["-q", "-o", "html", "--reports-dir", str(reports), "--phz-profile", "wl-a",
                    "--vpc-profile", "wl-b", "--vpc-profile", "wl-a"]) == 0
    path = capsys.readouterr().out.strip()
    assert path == str(reports / f"{OTHER_ACCT}+123456789012" / "phz-match_123456789012.html")
    page = open(path).read()
    assert "<th>Account</th>" in page and two_accounts["vpc_b"] in page
    assert f"phz-match_{OTHER_ACCT}+123456789012_123456789012.sh" in page


def test_moto_duplicate_vpc_profile_account_skipped(two_accounts, capsys, caplog, tmp_path):
    creds = tmp_path / "aws_credentials"
    creds.write_text(creds.read_text() + "[wl-a2]\naws_access_key_id = testing\naws_secret_access_key = testing\n")
    assert pm.main(["--json", "--phz-profile", "wl-a", "--vpc-profile", "wl-a,wl-b", "--vpc-profile", "wl-b,wl-a2"]) == 0
    assert {r["vpc_account"] for r in json.loads(capsys.readouterr().out)} == {OTHER_ACCT, "123456789012"}
    assert "--vpc-profile wl-a2 is account 123456789012, already read with --vpc-profile wl-a" in caplog.text


def test_several_vpc_profiles_reject_single_account_flags(capsys):
    assert pm.main(["-q", "--vpc-profile", "a,b", "--account", "123456789012"]) == 2
    assert pm.main(["-q", "--vpc-profile", "a", "--vpc-profile", "b", "--cli-vpc-profile", "x"]) == 2
    assert pm.main(["-q", "--region", "us-east-1", "--region", "nowhere"]) == 2


def test_single_profile_paths_unchanged(env, capsys, tmp_path, monkeypatch):
    (tmp_path / "aws_credentials").write_text("[wl-a]\naws_access_key_id = testing\naws_secret_access_key = testing\n")
    monkeypatch.setenv("VPCE_VPC_PROFILE", "wl-a")
    plan = tmp_path / "plan.sh"
    assert pm.main(["--json", "-q", "--plan", str(plan), "--cli-vpc-profile", "runner"]) == 0
    assert {r["vpc_account"] for r in json.loads(capsys.readouterr().out)} == {"123456789012"}
    assert f"--vpc VPCRegion=us-east-1,VPCId={env['spoke']} --profile runner" in plan.read_text()
    # --vpc-region wins over several --region values
    ec2w = boto3.client("ec2", region_name="us-west-2")
    west = ec2w.create_vpc(CidrBlock="10.7.0.0/16")["Vpc"]["VpcId"]
    assert pm.main(["--json", "-q", "--region", "us-east-1,eu-west-1", "--vpc-region", "us-west-2"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert {r["vpc_region"] for r in rows} == {"us-west-2"} and west in {r["vpc_id"] for r in rows}
    monkeypatch.setenv("AWS_REGION", "us-west-2")
    assert pm.main(["--json", "-q"]) == 0
    assert {r["vpc_region"] for r in json.loads(capsys.readouterr().out)} == {"us-west-2"}


def test_accounts_label_and_multi_skip_text():
    assert pm.accounts_label(["2" * 12, "1" * 12]) == "111111111111+222222222222"
    long = pm.accounts_label([f"{i:012d}" for i in range(10)])
    assert long.startswith("10-accounts-") and len(long) < 30
    zones = [ez("ZK", KMS)]
    own = [{"zone_id": "ZL", "zone_name": KMS, "zone_owner": "vpce.amazonaws.com"}]
    steps = pm.build_plan(pm.match([wv("vpc-a", zones=own)], zones), zones, HUB_ACCT)
    text = pm.plan_script(steps, HUB_ACCT, {WL_ACCT: "wl"}, "hub")
    assert f"account {WL_ACCT}: conflict:" in text


def test_vpc_profile_in_accounts_help(capsys):
    with pytest.raises(SystemExit):
        pm.main(["--help"])
    out = capsys.readouterr().out
    accounts = out[out.index("\naccounts:"):out.index("\nPHZ selection")]
    assert "\n  --vpc-profile PROFILE" in accounts


def test_moto_vpc_found_not_searched_again(two_accounts, capsys, caplog, monkeypatch):
    """Once every --vpc is found, later Regions and accounts are not read."""
    e = two_accounts
    calls = []
    real = pm.AccountSessions.client
    monkeypatch.setattr(pm.AccountSessions, "client", lambda self, svc, account=None, region=None:
                        (calls.append((self.profile, svc, region)), real(self, svc, account, region))[1])
    caplog.set_level("DEBUG", logger="phz_match")
    argv = ["--json", "--phz-profile", "wl-a", "--vpc-profile", "wl-b,wl-a", "--region", "us-east-1,us-west-2", "--vpc", e["vpc_b"]]
    assert pm.main(argv) == 0
    assert [r["vpc_id"] for r in json.loads(capsys.readouterr().out)] == [e["vpc_b"]]
    ec2 = [c for c in calls if c[1] == "ec2" and c[0] in ("wl-a", "wl-b") and c[2] in ("us-east-1", "us-west-2")]
    assert ("wl-b", "ec2", "us-west-2") not in ec2  # found in us-east-1
    assert "account 123456789012 not searched" in caplog.text
    assert "not found" not in caplog.text


# --------------------------------------------------------------------------- coverage-only views


def test_render_coverage_grid():
    import io

    zones = [ez("ZSSM", SSM, associated=[("us-east-1", "vpc-a")]), ez("ZKMS", KMS)]
    rows = pm.match([wv("vpc-a"), wv("vpc-b"), wv("vpc-eu", "eu-west-1")], zones)
    buf = io.StringIO()
    pm.render_coverage(rows, stream=buf)
    lines = buf.getvalue().splitlines()
    assert lines[0] == "us-east-1"
    assert lines[1].split() == ["VPC", "kms", "ssm"]
    assert lines[3].split() == ["vpc-a", "vpc-a", "—", "✓"]  # name, id, kms missing, ssm associated
    assert "No endpoint PHZ for eu-west-1: 1 VPC(s) without coverage." in buf.getvalue()
    assert "\033[" not in buf.getvalue()  # not a terminal
    multi = io.StringIO()
    pm.render_coverage(rows, multi_account=True, stream=multi)
    assert f"vpc-a vpc-a ({WL_ACCT})" in multi.getvalue()
    empty = io.StringIO()
    pm.render_coverage([], stream=empty)
    assert empty.getvalue() == "No workload VPCs selected.\n"


def test_moto_coverage_output(env, capsys):
    assert pm.main(["-q", "-o", "coverage"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("us-east-1\n") and "ssm" in out and env["spoke"] in out and "VPC_ID" not in out


def test_moto_html_coverage_only(env, capsys, tmp_path):
    out = tmp_path / "c.html"
    assert pm.main(["-q", "-o", "html", "--coverage-only", "--out", str(out)]) == 0
    page = out.read_text()
    assert 'class="matrix"' in page and env["spoke"] in page
    assert 'id="pairs"' not in page and "Association script" not in page and "Endpoint PHZs" not in page
    assert pm.main(["-q", "--coverage-only"]) == 2  # not with the table
    assert pm.main(["-q", "-o", "coverage", "--coverage-only"]) == 0
    reports = tmp_path / "reports"
    assert pm.main(["-q", "-o", "html", "--coverage-only", "--reports-dir", str(reports)]) == 0
    assert pm.main(["-q", "-o", "html", "--reports-dir", str(reports)]) == 0
    capsys.readouterr()
    acct = "123456789012"
    assert sorted(p.name for p in (reports / acct).iterdir()) == [f"phz-match-coverage_{acct}.html", f"phz-match_{acct}.html"]


def test_render_coverage_wide_names_align():
    import io

    zones = [ez("ZSSM", SSM)]
    vpcs = [wv("vpc-a"), wv("vpc-b")]
    vpcs[0].name = "生产"  # two wide characters = 4 columns
    buf = io.StringIO()
    pm.render_coverage(pm.match(vpcs, zones), stream=buf)
    body = [l for l in buf.getvalue().splitlines() if "vpc-" in l]
    assert {pm.display_width(l.split("—")[0]) for l in body} == {pm.display_width(body[0].split("—")[0])}
