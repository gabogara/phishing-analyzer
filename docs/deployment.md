# Deployment on AWS

| Component | Configuration |
|---|---|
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

> [!WARNING]
> The demo deployment uses HTTP. Add HTTPS (for example, with CloudFront) before sharing the API key with anyone.

## After the demo

Delete the Elastic Beanstalk environment and the RDS instance, and rotate every API key that was shared.
