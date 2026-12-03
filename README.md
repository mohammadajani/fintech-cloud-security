# Fintech Cloud Security Prototype

**Mohammad Husain ajani · Cloud Development · Modular Assignment 4**

The prototype protects a fictional transaction export and reports repeated failed logins. The design, security snippets, deployment instructions, and test evidence are included here. The consolidated report and short answer are in `submission/`.

## Repository contents

| Path | Purpose |
|---|---|
| `docs/security-strategy.md` | Threat model, architecture, permissions, and implementation snippets |
| `data/Customer_Transactions.csv` | Ten simulated customer transactions |
| `src/data/Threat_Log.json` | Seven simulated login events |
| `src/handlers.py`, `src/analyze.py` | Authorization, transaction access, and detection |
| `template.yaml`, `tools/demo.py` | AWS SAM deployment and AWS SDK demo |
| `evidence/` | Local test transcript, analyzed output, and validation matrix |
| `submission/` | Three-page report and short answer |

## Run the local demo on Windows

From the repository root, with Python 3.10 or newer:

```powershell
$env:PYTHONPATH = 'src'
python -m unittest discover -s tests -v
python src/analyze.py
```

The suite tests application authorization with simulated verified claims and substitutes a local function for the S3 read. It also checks the rolling window and the supplied JSON dataset. Expected sample result: seven events reviewed and one alert for `192.0.2.10`.

## Deploy in an AWS lab account

Use an AWS account authorized for the assignment. AWS CLI credentials and SAM CLI are required. S3, Cognito, KMS, API Gateway, and Lambda are deployed in one Region. Some resources, including the customer-managed KMS key, can incur charges.

```powershell
python -m pip install -r requirements.txt
aws sts get-caller-identity
sam validate --lint
sam build
sam deploy --guided
```

Name the stack `fintech-cloud-security`, select a Region, and approve SAM's IAM role creation when prompted. Copy the `ApiUrl`, `UserPoolId`, `ClientId`, `Bucket`, and `KeyArn` stack outputs. The transaction CSV is outside the Lambda code directory so it is uploaded only during the next step.

In the Cognito user pool console, create demo users `reader` and `analyst` with temporary passwords. Assign `reader` to `TransactionReader` and `analyst` to `SecurityAnalyst`. The check script prompts for passwords and handles the initial password-change challenge.

```powershell
python tools/demo.py --region REGION upload --bucket BUCKET --key-arn KEY_ARN
python tools/demo.py --region REGION check --api-url API_URL --client-id CLIENT_ID
```

Replace the uppercase placeholders with your stack outputs. The upload identity needs S3 put and read-metadata access to the object and KMS key-use permissions. Save the verification line for SSE-KMS and the endpoint status results as cloud evidence. For the walkthrough, show the architecture, the local alert, the encrypted object properties, and the HTTP status checks.

After collecting evidence, empty the demo bucket and delete the stack to clean up the lab resources. CloudFormation cannot delete a nonempty bucket.

## Verification status

Nine local tests passed on Windows using Python 3.10.11. The AWS stack reached CREATE_COMPLETE in ap-southeast-2 on 3 December 2026. SSE-KMS verification and all five live API checks passed. See [validation results](evidence/validation.md).

## AWS references

- [SAM JWT authorizer example](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/serverless-controlling-access-to-apis-oauth2-authorizer.html)
- [API Gateway JWT validation](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-jwt-authorizer.html)
- [S3 encryption with KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)
- [Cognito authentication flows](https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-implement.html)
