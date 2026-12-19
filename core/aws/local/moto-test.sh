#!/usr/bin/env bash
# lab-aws against a mock AWS (moto's server): preflight, up (with no SSH
# install: the mock's instances do not boot), what up created, down, and
# that nothing of the lab's is left; then sweep of a run left half made.
# Checks that creating and deleting work, not that instances boot.
#
#   local/moto-test.sh        needs moto_server (pip install 'moto[server]') and the AWS CLI
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
port="${MOTO_PORT:-5055}"
tmp="$(mktemp -d)"
moto_server -p "$port" > "$tmp/moto.log" 2>&1 &
moto=$!
trap 'kill $moto 2>/dev/null || true; rm -rf "$tmp"' EXIT
export AWS_ENDPOINT_URL="http://127.0.0.1:$port" AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 LAB_AWS_HOME="$tmp/home" LAB_MY_IP=203.0.113.9 LAB_SKIP_INSTALL=1
for _ in $(seq 50); do curl -s -o /dev/null "$AWS_ENDPOINT_URL" && break; sleep 0.2; done
ami="$(aws ec2 describe-images --owners amazon --query 'Images[?Architecture==`x86_64`]|[0].ImageId' --output text)"
export LAB_AMI_AMD64="$ami" LAB_AMI_ARM64="$ami"
fail() { echo "FAIL  $*"; exit 1; }
count() { aws ec2 "$@" --output text | wc -w; }

"$here/lab-aws" preflight 2> "$tmp/preflight" || { cat "$tmp/preflight"; fail "preflight"; }
grep -q "nothing was created" "$tmp/preflight" || fail "preflight did not finish"
[[ $(count describe-vpcs --filters Name=tag:lab,Values=lab-core-aws --query 'Vpcs[].VpcId') == 0 ]] || fail "preflight created something"
echo "ok    preflight: reads the account, creates nothing"

"$here/lab-aws" up 2> "$tmp/up" || { cat "$tmp/up"; fail "up"; }
run="$(basename "$(readlink "$tmp/home/current")")"
f=(--filters "Name=tag:lab-run,Values=$run")
n="$(count describe-instances "${f[@]}" Name=instance-state-name,Values=running --query 'Reservations[].Instances[].InstanceId')"
[[ $n == 4 ]] || fail "up made $n instances, not 4"
azs="$(aws ec2 describe-instances "${f[@]}" --query 'Reservations[].Instances[].Placement.AvailabilityZone' --output text | tr '\t' '\n' | sort -u | wc -l)"
[[ $azs == 3 ]] || fail "the instances are in $azs zones, not 3"
for id in $(aws ec2 describe-instances "${f[@]}" --query 'Reservations[].Instances[].InstanceId' --output text); do
  b="$(aws ec2 describe-instance-attribute --instance-id "$id" --attribute instanceInitiatedShutdownBehavior --query 'InstanceInitiatedShutdownBehavior.Value' --output text)"
  [[ $b == terminate ]] || fail "$id: shutdown behaviour $b, not terminate"
  aws ec2 describe-instance-attribute --instance-id "$id" --attribute userData --query UserData.Value --output text | base64 -d | grep -q '^shutdown -h +60' \
    || fail "$id: no self-termination in its user data"
done
[[ $(count describe-vpcs "${f[@]}" --query 'Vpcs[].VpcId') == 1 ]] || fail "no VPC of the run's own"
[[ $(count describe-subnets "${f[@]}" --query 'Subnets[].SubnetId') == 4 ]] || fail "not 4 subnets (one per node, one for the client)"
sg="$(aws ec2 describe-security-groups "${f[@]}" --query 'SecurityGroups[0].IpPermissions' --output json)"
grep -q '203.0.113.9/32' <<< "$sg" || fail "SSH is not limited to this machine's address: $sg"
[[ -s $tmp/home/current/key && $(stat -c %a "$tmp/home/current/key") == 600 ]] || fail "no private key, or readable by others"
grep -q 'about \$0.37' "$tmp/up" || fail "up did not print the cost per hour"
echo "ok    up: 4 instances in 3 zones, each terminating itself, in a VPC of their own; SSH from one address; the cost printed"

"$here/lab-aws" down 2> "$tmp/down" || { cat "$tmp/down"; fail "down"; }
left="$(aws ec2 describe-instances --filters Name=tag:lab,Values=lab-core-aws Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text)"
[[ -z $left ]] || fail "instances left after down: $left"
for q in "describe-vpcs --query Vpcs[].VpcId" "describe-subnets --query Subnets[].SubnetId" "describe-security-groups --query SecurityGroups[].GroupId" \
         "describe-internet-gateways --query InternetGateways[].InternetGatewayId" "describe-key-pairs --query KeyPairs[].KeyName" "describe-volumes --query Volumes[].VolumeId"; do
  # shellcheck disable=SC2086
  r="$(aws ec2 $q --filters "Name=tag:lab-run,Values=$run" --output text)"
  [[ -z $r ]] || fail "left after down ($q): $r"
done
echo "ok    down: nothing of the run is left (instances, VPC, subnets, security group, gateway, key, volumes)"

T='ResourceType=%s,Tags=[{Key=lab,Value=lab-core-aws},{Key=lab-run,Value=lab-half-made}]'
# shellcheck disable=SC2059
{
  aws ec2 create-vpc --cidr-block 10.42.0.0/16 --tag-specifications "$(printf "$T" vpc)" > /dev/null
  aws ec2 create-internet-gateway --tag-specifications "$(printf "$T" internet-gateway)" > /dev/null
  aws ec2 create-volume --availability-zone us-east-1a --size 1 --tag-specifications "$(printf "$T" volume)" > /dev/null
  aws ec2 create-key-pair --key-name lab-half-made --tag-specifications "$(printf "$T" key-pair)" > /dev/null
}
"$here/lab-aws" sweep 2> "$tmp/sweep" || { cat "$tmp/sweep"; fail "sweep"; }
for q in "describe-vpcs --query Vpcs[].VpcId" "describe-internet-gateways --query InternetGateways[].InternetGatewayId" \
         "describe-key-pairs --query KeyPairs[].KeyName" "describe-volumes --query Volumes[].VolumeId"; do
  # shellcheck disable=SC2086
  r="$(aws ec2 $q --filters Name=tag:lab,Values=lab-core-aws --output text)"
  [[ -z $r ]] || fail "left after sweep ($q): $r"
done
echo "ok    sweep: a run left half made (a VPC, a gateway never attached, a volume, a key) is deleted"

# The db cluster's own resources (lab-aws boot-db): the run's bucket, the
# instance role with S3 on that bucket only, its profile, the target group
# (/health on 8091) and the internal ALB; then down deletes them all.
"$here/lab-aws" up --native 2> "$tmp/up-native" || { cat "$tmp/up-native"; fail "up --native"; }
run="$(basename "$(readlink "$tmp/home/current")")"
"$here/lab-aws" db-infra 2> "$tmp/db-infra" || { cat "$tmp/db-infra"; fail "db-infra"; }
aws s3api head-bucket --bucket "$run-db" > /dev/null || fail "no bucket $run-db"
aws s3api get-bucket-tagging --bucket "$run-db" --output text | grep -q "$run" || fail "the bucket is not tagged with its run"
aws iam get-role-policy --role-name "$run-db" --policy-name "$run-db" --output json | grep -q "arn:aws:s3:::$run-db/\*" || fail "the role's policy is not the run's bucket alone"
aws iam get-instance-profile --instance-profile-name "$run-db" --query 'InstanceProfile.Roles[0].RoleName' --output text | grep -qx "$run-db" || fail "no instance profile with the role"
tg="$(aws elbv2 describe-target-groups --names "$run-tg" --query 'TargetGroups[0].[HealthCheckPort,HealthCheckPath,Port]' --output text)"
[[ $(tr -s '\t ' ' ' <<< "$tg") == "8091 /health 8080" ]] || fail "the target group checks $tg, not 8091 /health with traffic on 8080"
[[ $(aws elbv2 describe-load-balancers --names "$run-db" --query 'LoadBalancers[0].Scheme' --output text) == internal ]] || fail "the ALB is not internal"
echo "ok    db-infra: the run's bucket, a role for S3 on it alone and its profile, a target group checking /health on 8091, an internal ALB"
echo lease > "$tmp/lease" && aws s3api put-object --bucket "$run-db" --key db/d0/lease --body "$tmp/lease" > /dev/null
"$here/lab-aws" down 2> "$tmp/down-native" || { cat "$tmp/down-native"; fail "down (native)"; }
aws s3api head-bucket --bucket "$run-db" > /dev/null 2>&1 && fail "the bucket $run-db is left after down"
aws iam get-role --role-name "$run-db" > /dev/null 2>&1 && fail "the role $run-db is left after down"
aws iam get-instance-profile --instance-profile-name "$run-db" > /dev/null 2>&1 && fail "the instance profile $run-db is left after down"
aws elbv2 describe-load-balancers --names "$run-db" > /dev/null 2>&1 && fail "the ALB $run-db is left after down"
aws elbv2 describe-target-groups --names "$run-tg" > /dev/null 2>&1 && fail "the target group $run-tg is left after down"
[[ $(count describe-vpcs --filters "Name=tag:lab-run,Values=$run" --query 'Vpcs[].VpcId') == 0 ]] || fail "the VPC is left after down"
echo "ok    down: the db cluster's bucket (with what was in it), role, profile, target group and ALB deleted with the run"
