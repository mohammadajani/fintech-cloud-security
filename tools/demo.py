import argparse
from getpass import getpass
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import boto3


def upload(args):
    s3 = boto3.client("s3", region_name=args.region)
    key = "data/Customer_Transactions.csv"
    source = Path(__file__).resolve().parents[1] / "data/Customer_Transactions.csv"
    s3.upload_file(str(source), args.bucket, key, ExtraArgs={
        "ServerSideEncryption": "aws:kms",
        "SSEKMSKeyId": args.key_arn,
    })
    metadata = s3.head_object(Bucket=args.bucket, Key=key)
    if metadata.get("ServerSideEncryption") != "aws:kms":
        raise SystemExit("SSE-KMS verification failed")
    if metadata.get("SSEKMSKeyId") != args.key_arn:
        raise SystemExit("Unexpected KMS key")
    print("SSE-KMS and configured key verified")


def token(client, client_id, username):
    result = client.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": getpass(f"{username} password: ")},
    )
    if result.get("ChallengeName") == "NEW_PASSWORD_REQUIRED":
        result = client.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="NEW_PASSWORD_REQUIRED",
            Session=result["Session"],
            ChallengeResponses={
                "USERNAME": username,
                "NEW_PASSWORD": getpass(f"{username} new password: "),
            },
        )
    if "AuthenticationResult" not in result:
        raise SystemExit("Complete Cognito's sign-in challenge before running the demo.")
    return result["AuthenticationResult"]["AccessToken"]


def check(api, route, expected, access_token=None):
    headers = {"Authorization": f"Bearer {access_token}"} if access_token else {}
    request = Request(f"{api.rstrip('/')}/{route}", headers=headers)
    try:
        with urlopen(request, timeout=15) as reply:
            status, body = reply.status, reply.read().decode()
    except HTTPError as error:
        with error:
            status, body = error.code, None
    print(f"GET /{route} expected {expected}, observed {status}")
    if status != expected:
        raise SystemExit(1)
    if body:
        print(body)


def demo(args):
    cognito = boto3.client("cognito-idp", region_name=args.region)
    check(args.api_url, "transactions", 401)
    reader = token(cognito, args.client_id, args.reader)
    analyst = token(cognito, args.client_id, args.analyst)
    check(args.api_url, "transactions", 403, analyst)
    check(args.api_url, "transactions", 200, reader)
    check(args.api_url, "alerts", 403, reader)
    check(args.api_url, "alerts", 200, analyst)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--region", required=True)
    commands = parser.add_subparsers(required=True)
    upload_parser = commands.add_parser("upload")
    upload_parser.add_argument("--bucket", required=True)
    upload_parser.add_argument("--key-arn", required=True)
    upload_parser.set_defaults(run=upload)
    demo_parser = commands.add_parser("check")
    demo_parser.add_argument("--api-url", required=True)
    demo_parser.add_argument("--client-id", required=True)
    demo_parser.add_argument("--reader", default="reader")
    demo_parser.add_argument("--analyst", default="analyst")
    demo_parser.set_defaults(run=demo)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()


