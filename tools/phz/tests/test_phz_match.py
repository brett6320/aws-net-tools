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
    return {(r["vpc_id"], r["zone_id"]): r for r in rows}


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
    assert rows[("vpc-a", "ZSSM")]["status"] == "associated"
    assert rows[("vpc-a", "ZSTS")]["status"] == "authorized"
    assert rows[("vpc-a", "ZKMS")]["status"] == "conflict"
    assert "own endpoint with private DNS" in rows[("vpc-a", "ZKMS")]["note"]
    assert rows[("vpc-a", "ZLOGS")]["status"] == "conflict"
    assert "333333333333" in rows[("vpc-a", "ZLOGS")]["note"]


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
    assert set(anyr) == {("vpc-eu", "ZE"), ("vpc-eu", "ZW")}
    assert "endpoint in us-east-1" in anyr[("vpc-eu", "ZE")]["note"]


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
    assert ("ZKMS", "conflict") in skipped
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

        # moto doesn't implement the vpc-endpoint-id filter; look the endpoints up by ID instead
        def hub_endpoints(sessions, account, zones):
            eps = ec2.describe_vpc_endpoints(VpcEndpointIds=[v for z in zones for v in z.endpoints])["VpcEndpoints"]
            for z in zones:
                z.hub_vpcs |= {e["VpcId"] for e in eps if e["VpcEndpointId"] in z.endpoints}

        monkeypatch.setattr(pm, "describe_hub_endpoints", hub_endpoints)
        yield {"hub": hub, "spoke": spoke, "ssm": ssm, "plain": plain, "r53": r53}


def test_moto_end_to_end(env, capsys, tmp_path):
    plan = tmp_path / "plan.sh"
    assert pm.main(["--json", "-q", "--plan", str(plan)]) == 0
    rows = json.loads(capsys.readouterr().out)
    got = {r["vpc_id"]: (r["zone_id"], r["status"], r["vpc_name"]) for r in rows}
    assert got[env["spoke"]] == (env["ssm"], "missing", "spoke")
    assert env["hub"] not in got  # hosts the endpoint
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


def test_match_same_name_zones_only_one_planned():
    zones = [ez("ZB", "corp.vpce.example", region="us-west-2"), ez("ZA", "corp.vpce.example")]
    rows = by_pair(pm.match([wv("vpc-a")], zones, any_region=True))
    assert rows[("vpc-a", "ZA")]["status"] == "missing"  # same Region wins
    assert rows[("vpc-a", "ZB")]["status"] == "conflict"
    steps = pm.build_plan(list(rows.values()), zones, HUB_ACCT)
    assert {s.zone_id for s in steps if not s.skipped} == {"ZA"}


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
