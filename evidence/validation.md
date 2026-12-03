# Validation summary

Local execution used Python 3.10.11 on Windows. All nine checks passed. See [test transcript](local-tests.txt) and [analyzed output](alerts.json).

| Local check | Observed result |
|---|---|
| Fixture replay | Seven events reviewed, one alert for 192.0.2.10 |
| Isolated failure | Zero alerts |
| Five failures spread beyond the window | Zero alerts |
| Unsorted events with an exact five-minute boundary | One alert |
| Analyst on transaction handler | 403 before the storage reader was called |
| Reader on transaction handler | 200 using a substituted storage reader |
| ID token claims on alerts handler | 403 |
| Missing verified claims at handler | 403 |
| Analyst and reader on alerts handler | 200 and 403, respectively |

## Live AWS verification

Verified on 3 December 2026 from the deployment, Cognito group, S3, and CloudShell evidence.

| AWS check | Expected | Observed |
|---|---|---|
| CloudFormation stack in ap-southeast-2 | CREATE_COMPLETE | CREATE_COMPLETE |
| CSV object metadata | SSE-KMS with the configured key | Verified by SDK and S3 console |
| Transactions, no token | 401 | 401 |
| Transactions, analyst | 403 | 403 |
| Transactions, reader | 200 | 200 with 10 simulated transactions |
| Alerts, reader | 403 | 403 |
| Alerts, analyst | 200 | 200 with one alert from seven events |
