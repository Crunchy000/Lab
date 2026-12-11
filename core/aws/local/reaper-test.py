"""The reaper (aws/reaper/reaper.py) against a mock AWS (moto): an instance
younger than the limit stays; past it, it is terminated in every region;
lab-reaper=keep is left alone; the test mode touches only its tagged
instance. usage: python3 core/aws/local/reaper-test.py (needs moto, boto3)."""
import sys, types, boto3, os
os.environ.update(AWS_DEFAULT_REGION="eu-north-1", AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x")
from moto import mock_aws
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reaper"))
with mock_aws():
    import reaper
    e = boto3.client("ec2", region_name="eu-north-1")
    u = boto3.client("ec2", region_name="us-east-1")
    def run(c, tags):
        a = c.describe_images()["Images"][0]["ImageId"]
        return c.run_instances(ImageId=a, MinCount=1, MaxCount=1, InstanceType="t4g.nano",
            TagSpecifications=[{"ResourceType":"instance","Tags":[{"Key":k,"Value":v} for k,v in tags.items()]}] if tags else [])["Instances"][0]["InstanceId"]
    a = run(e, {"lab-reaper-test":"1"}); b = run(e, {}); k = run(u, {"lab-reaper":"keep"}); d = run(u, {})
    ctx = types.SimpleNamespace(invoked_function_arn="arn:aws:lambda:eu-north-1:123456789012:function:lab-reaper")
    # normal run: nothing is an hour old
    r = reaper.handler({}, ctx); assert r["acted_on"] == [], r
    # test mode: only the tagged one
    r = reaper.handler({"test_tag":"lab-reaper-test","max_minutes":0}, ctx)
    assert [x["arn"].split("/")[-1] for x in r["acted_on"]] == [a], r
    st = lambda c, i: c.describe_instances(InstanceIds=[i])["Reservations"][0]["Instances"][0]["State"]["Name"]
    assert st(e, a) in ("shutting-down","terminated") and st(e, b) == "running"
    # an hour limit of 0: everything but the kept one, in every region
    reaper.MAX_MINUTES = 0
    r = reaper.handler({}, ctx)
    got = sorted(x["arn"].split("/")[-1] for x in r["acted_on"])
    assert got == sorted([b, d]), (got, r)
    assert st(u, k) == "running" and r["regions"] > 3
    print("ok", r["regions"], "regions")
