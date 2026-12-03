import csv
import io
import json
import os

from analyze import summarize


def response(status, payload):
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(payload),
    }


def has_access(event, required_group):
    claims = (event.get("requestContext", {}).get("authorizer", {})
              .get("jwt", {}).get("claims", {}))
    groups = claims.get("cognito:groups", [])
    if isinstance(groups, str):
        try:
            groups = json.loads(groups)
        except ValueError:
            # API Gateway can forward JWT arrays as a bracketed string.
            groups = groups.strip("[]").replace(",", " ").split()
    return (
        claims.get("token_use") == "access"
        and isinstance(groups, (list, tuple))
        and required_group in groups
    )


def read_transactions():
    import boto3

    result = boto3.client("s3").get_object(
        Bucket=os.environ["TRANSACTION_BUCKET"],
        Key="data/Customer_Transactions.csv",
    )
    with result["Body"] as body:
        rows = csv.DictReader(io.StringIO(body.read().decode("utf-8")))
        return [
            {field: row[field] for field in ("transaction_id", "amount", "currency", "status")}
            for row in rows
        ]


def transactions(event, context):
    if not has_access(event, "TransactionReader"):
        return response(403, {"error": "Forbidden"})
    return response(200, {"transactions": read_transactions()})


def alerts(event, context):
    if not has_access(event, "SecurityAnalyst"):
        return response(403, {"error": "Forbidden"})
    return response(200, summarize())
