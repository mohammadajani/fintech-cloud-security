# Security strategy and architecture

**Mohammad Husain ajani · Modular Assignment 4**

The prototype covers two read-only employee workflows for a fintech migration. It uses fictional transactions and a fixed log fixture. Its trust boundaries are the public HTTPS endpoint, the authenticated API integration, and private cloud storage.

| Threat | Security layer | Control |
|---|---|---|
| Anonymous requests and invalid tokens | Application | Cognito-issued JWT and API Gateway validation |
| Valid users exceeding their duties | Application | Separate groups checked in the relevant handler |
| Excessive workload privileges | Data and infrastructure | Separate Lambda execution roles and object-scoped S3 permission |
| Public or unencrypted transaction storage | Data | S3 Block Public Access, SSE-KMS, and restricted key usage |
| Interception in transit | Network | HTTPS API endpoint and S3 policy denying insecure transport |
| Repeated failed sign-ins | Monitoring | Per-IP rolling five-minute failure detection and an analyst alert |

```mermaid
flowchart LR
    U[Demo users] -->|Sign in| C[Cognito user pool]
    C -->|Access JWT| U
    U -->|HTTPS and JWT| G[API Gateway HTTP API]
    G -->|Verified claims| T[Transactions Lambda]
    G -->|Verified claims| A[Alerts Lambda]
    T -->|Scoped IAM role| S[Private transaction object in S3]
    S -->|SSE-KMS| K[KMS key]
    A -->|Reads bundled log| L[Threat Log JSON]
```

## Permissions

| Principal | Allowed access |
|---|---|
| TransactionReader | Read the simulated transaction projection via `GET /transactions` |
| SecurityAnalyst | Read the detection summary via `GET /alerts` |
| Transactions Lambda role | Read the named S3 object, decrypt with the demo key through S3, and write function logs |
| Alerts Lambda role | Write function logs and read the packaged fixture from its code bundle |

## Implementation excerpts

Cognito authentication through the Python AWS SDK, with passwords entered interactively in the demo:

```python
result = client.initiate_auth(
    ClientId=client_id,
    AuthFlow="USER_PASSWORD_AUTH",
    AuthParameters={"USERNAME": username, "PASSWORD": password},
)
access_token = result["AuthenticationResult"]["AccessToken"]
```

An API Gateway JWT authorizer checks token validity. The function checks the verified access-token claims and group before calling the transaction reader:

```python
if not has_access(event, "TransactionReader"):
    return response(403, {"error": "Forbidden"})
return response(200, {"transactions": read_transactions()})
```

The upload requests SSE-KMS explicitly and the demo verifies both encryption mode and configured key from object metadata:

```python
s3.upload_file(str(source), args.bucket, key, ExtraArgs={
    "ServerSideEncryption": "aws:kms",
    "SSEKMSKeyId": args.key_arn,
})
metadata = s3.head_object(Bucket=args.bucket, Key=key)
```

The analyst output is a batch detector. An alert suggests reviewing sign-in activity and considering rate limiting. A production extension would consume live authentication events, measure false positives, and add an independently tested response workflow.
