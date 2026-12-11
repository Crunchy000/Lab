"""lab-reaper: terminate every EC2 instance older than MAX_MINUTES, in every
region the account has enabled. An AWS Lambda run every hour by an
EventBridge rule (lab-aws reaper install), so nothing the lab starts outlives
the session that started it, whatever happens to that session or the machine
it ran on. The instances' own timer (shutdown -h, lab-aws up --ttl) is the
first line; this is the one that needs nothing of the instance.

An instance tagged lab-reaper=keep is left alone (for something meant to run
longer; nothing the lab starts carries it).

The event may name a tag key (test_tag) and an age (max_minutes): then only
instances carrying that key are looked at, at that age. lab-aws reaper test
uses it to show the reaper terminating an instance it started for the test,
without waiting an hour and without touching anything else.
"""
import datetime
import json
import os

import boto3

MAX_MINUTES = int(os.environ.get("MAX_MINUTES", "60"))
LIVE = ["pending", "running", "stopping", "stopped"]


def old_instances(ec2, max_minutes, tag, now):
    filters = [{"Name": "instance-state-name", "Values": LIVE}]
    if tag:
        filters.append({"Name": "tag-key", "Values": [tag]})
    for page in ec2.get_paginator("describe_instances").paginate(Filters=filters):
        for res in page["Reservations"]:
            for i in res["Instances"]:
                tags = {t["Key"]: t["Value"] for t in i.get("Tags", [])}
                if tags.get("lab-reaper") == "keep":
                    continue
                age = (now - i["LaunchTime"]).total_seconds() / 60
                if age >= max_minutes:
                    yield i["InstanceId"], i["InstanceType"], i["State"]["Name"], int(age), tags.get("Name", "")


def handler(event, context):
    event = event if isinstance(event, dict) else {}
    tag = event.get("test_tag")
    max_minutes = int(event.get("max_minutes", MAX_MINUTES)) if tag else MAX_MINUTES
    now = datetime.datetime.now(datetime.timezone.utc)
    regions = [r["RegionName"] for r in boto3.client("ec2").describe_regions()["Regions"]]
    done, failed, denied = [], [], []
    for region in regions:
        ec2 = boto3.client("ec2", region_name=region)
        try:
            old = list(old_instances(ec2, max_minutes, tag, now))
        except Exception as e:
            code = getattr(e, "response", {}).get("Error", {}).get("Code", "")
            if code in ("UnauthorizedOperation", "AuthFailure", "OptInRequired"):
                # A region the account may not use (an organization's SCP
                # denies it): it cannot hold instances either.
                denied.append(region)
            else:
                failed.append({"region": region, "error": str(e)[:200]})
            continue
        for iid, itype, state, age, name in old:
            arn = f"arn:aws:ec2:{region}:{context.invoked_function_arn.split(':')[4] if context else '?'}:instance/{iid}"
            rec = {"action": "terminate", "arn": arn, "type": itype, "state": state, "age_min": age, "name": name}
            try:
                ec2.terminate_instances(InstanceIds=[iid])
            except Exception as e:
                # Termination protection: stop it at least (no compute charge).
                rec["terminate_error"] = str(e)[:200]
                rec["action"] = "stop"
                try:
                    ec2.stop_instances(InstanceIds=[iid], Force=True)
                except Exception as e2:
                    rec["action"] = "none"
                    rec["stop_error"] = str(e2)[:200]
                    failed.append(rec)
            print(json.dumps(rec))
            done.append(rec)
    summary = {"lab-reaper": "run", "max_minutes": max_minutes, "test_tag": tag, "regions": len(regions),
               "denied": len(denied), "acted_on": len(done), "failed": failed}
    print(json.dumps(summary))
    return {"acted_on": done, "failed": failed, "max_minutes": max_minutes, "regions": len(regions)}
