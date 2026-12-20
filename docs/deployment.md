# Deployment on AWS

| Component | Configuration |
|---|---|
| HTTPS | CloudFront in front of Elastic Beanstalk: redirects HTTP to HTTPS, no caching |
| Application | Elastic Beanstalk, Java SE platform (Corretto 21 on Amazon Linux 2023), single instance, `t3.small` |
| Database | Amazon RDS for PostgreSQL 16, `db.t4g.micro`, 20 GB, Single-AZ, **no public access** |
| Network | Default VPC; the RDS security group allows port 5432 **only** from the Elastic Beanstalk security group |
| Secrets | Elastic Beanstalk environment properties |

## Environment properties

Set the same variables as in [Configuration](../README.md#configuration), plus:

```
SERVER_PORT=5000                 # Elastic Beanstalk's nginx forwards to port 5000
DB_URL=jdbc:postgresql://<rds-endpoint>:5432/phishing_agent
APP_API_KEY=...                  # different from the local key
```

## Build and deploy

```bash
./mvnw clean package
# Upload target/phishing-agent-0.0.1-SNAPSHOT.jar in the Elastic Beanstalk console
```

## CI/CD with GitHub Actions

| Workflow | Runs on | What it does |
|---|---|---|
| [CI](../.github/workflows/ci.yml) | Every push to `main` and every pull request | Builds with `./mvnw verify` against a PostgreSQL 16 service and keeps the jar for 7 days |
| [Deploy](../.github/workflows/deploy.yml) | Manually, from the Actions tab, on `main` only | Runs CI, uploads the jar to S3, creates an application version and deploys it to Elastic Beanstalk |

CI needs no secrets: the tests mock every external service, so the API keys are placeholders.

Deploy signs in to AWS with OpenID Connect, so no AWS access keys are stored in GitHub. Before the first run:

1. In IAM, add the identity provider `token.actions.githubusercontent.com` with audience `sts.amazonaws.com`.
2. Create a role that trusts it only for this repository's `production` environment, with the `AdministratorAccess-AWSElasticBeanstalk` policy. The trust policy must match the `sub` claim GitHub sends, which for this repository uses immutable IDs: `repo:gabogara@46224764/phishing-analyzer@1467363255:environment:production`. Check the prefix with `gh api repos/gabogara/phishing-analyzer/actions/oidc/customization/sub`; the older `repo:gabogara/phishing-analyzer:...` format is rejected.
3. In the repository settings, create the environment `production` and add these variables:

| Variable | Example |
|---|---|
| `AWS_ROLE_ARN` | `arn:aws:iam::<account-id>:role/github-deploy` |
| `AWS_REGION` | `us-east-1` |
| `EB_APPLICATION` | Elastic Beanstalk application name |
| `EB_ENVIRONMENT` | Elastic Beanstalk environment name |
| `EB_S3_BUCKET` | `elasticbeanstalk-<region>-<account-id>` |

The application's own secrets stay in the Elastic Beanstalk environment properties; the workflow never reads them.

## HTTPS with CloudFront

AWS does not issue certificates for the default `elasticbeanstalk.com` address, so CloudFront provides the HTTPS URL (`https://<id>.cloudfront.net`) without a custom domain.

| Setting | Value | Why |
|---|---|---|
| Origin | Elastic Beanstalk domain, **HTTP only**, port 80 | The Elastic Beanstalk environment has no certificate |
| Origin response timeout | 60 seconds | The analysis can take up to a minute; Elastic Beanstalk's nginx also stops at 60 seconds |
| Viewer protocol policy | Redirect HTTP to HTTPS | The API key must never travel over plain HTTP |
| Allowed methods | GET, HEAD, OPTIONS, PUT, POST, PATCH, DELETE | The analysis is a `POST` |
| Cache policy | `CachingDisabled` | Every response is a different analysis |
| Origin request policy | `AllViewerExceptHostHeader` | Forwards the `X-API-Key` header and the uploaded file |

No code changes are needed: TLS ends at CloudFront, and the page calls the API on the same origin.

> [!WARNING]
> HTTPS covers only the browser-to-CloudFront leg. CloudFront reaches Elastic Beanstalk over HTTP, and the Elastic Beanstalk URL still answers over HTTP: share only the CloudFront URL.

## After the demo

Delete the CloudFront distribution, the Elastic Beanstalk environment and the RDS instance, and rotate every API key that was shared.
