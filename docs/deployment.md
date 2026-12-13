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
