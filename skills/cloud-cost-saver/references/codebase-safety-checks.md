# Codebase Safety-Check Playbook (`ccs` Findings)

Consult the matching rule section below during **Step 3** of `cloud-cost-saver` to verify `finding.safety_checks` against application and IaC source code before recommending an automated patch.

---

## Compute & Logging (`LAMBDA-*`, `CW-*`)

### `LAMBDA-002` — Switch Lambda Architecture from `x86_64` to `arm64` (20% off compute)
Inspect the function's handler directory, build manifest, and layers:
- **Node.js (`package.json`, lockfiles):** Pure JS/TS and AWS SDK v3 packages are `arm64`-safe. Check for native N-API / `node-gyp` addons (`sharp`, `bcrypt`, `canvas`, `sqlite3`, `better-sqlite3`, `@prisma/client`, `datadog-lambda-js`). If present, verify the build step bundles `linux-arm64` binaries (e.g., `esbuild`/SAM `--use-container` on `arm64` or Prisma `binaryTargets = ["native", "linux-arm64-openssl-3.0.x"]`).
- **Python (`requirements.txt`, `pyproject.toml`, `Pipfile`):** Pure Python is `arm64`-safe. If C/Rust wheels are used (`numpy`, `pandas`, `psycopg2-binary`, `cryptography`, `pydantic-core`, `orjson`, `pillow`), verify `sam build` or Docker bundling targets `arm64` (`manylinux_2_17_aarch64`) rather than pre-vendored `x86_64` `.so` files.
- **Rust / Go (`Cargo.toml`, `go.mod`, `Makefile`):** Check cross-compilation targets (`aarch64-unknown-linux-gnu` / `cargo lambda build --arm64` or `GOARCH=arm64` with `provided.al2023`). Mark `NEEDS APP EDIT` if build scripts hardcode `x86_64` / `GOARCH=amd64`.
- **Container Lambdas (`Dockerfile`):** Check `FROM` base images (e.g., `public.ecr.aws/lambda/python:3.12-arm64` or `--platform=linux/arm64`) and any `curl`/`apt` binary downloads inside `RUN` steps that hardcode `amd64` / `x86_64`.
- **Lambda Layers (`Layers` property):** Check hardcoded layer ARNs (e.g., AWS Insights, Powertools, Datadog, OpenTelemetry) — many third-party layer ARNs embed `-Arm64` or distinct version numbers per architecture.

### `LAMBDA-001`, `CW-001`, `CW-002` — Explicit Log Groups & Log Retention (`14`–`30` days)
- Check repository compliance docs, `AGENTS.md`, or comments near existing `AWS::Logs::LogGroup` resources for regulatory audit windows (SOC2/HIPAA/PCI).
- For `LAMBDA-001`, check whether the function sets a custom `FunctionName`; ensure the new `AWS::Logs::LogGroup` matches `/aws/lambda/${FunctionName}` (or sets `LoggingConfig.LogGroup` directly on the Lambda resource so no name drift is possible).

### `CW-003` — CloudWatch Logs `INFREQUENT_ACCESS` Class (50% off ingestion)
`INFREQUENT_ACCESS` does **not** support real-time CloudWatch features or KMS customer-managed keys. Search the template and sibling stacks for references to the Log Group logical ID or name:
- `AWS::Logs::MetricFilter` -> if present, classify **`KEEP / SUPPRESS`** (`# ccs-ignore: CW-003 -- uses MetricFilter`).
- `AWS::Logs::SubscriptionFilter` (forwarding to Kinesis, Firehose, OpenSearch, Datadog/Splunk Lambda) -> if present, classify **`KEEP / SUPPRESS`**.
- `KmsKeyId` on the `AWS::Logs::LogGroup` -> `INFREQUENT_ACCESS` rejects KMS CMKs; if KMS encryption is required, classify **`KEEP / SUPPRESS`**.
- Data Protection policies (`DataProtectionPolicy`) or CloudWatch Anomaly Detectors / Live Tail operational runbooks -> if used, classify **`KEEP / SUPPRESS`**.
- If logs are only queried ad-hoc via CloudWatch Logs Insights, classify **`SAFE`**.

### `LAMBDA-004` — Async `MaximumRetryAttempts: 0`
- Check how the function is invoked (`Events` in SAM, `addEventSource` / `onEvent` in CDK) and whether `DestinationConfig.OnFailure` or `DeadLetterConfig` is configured.
- If the function is idempotent and errors are transient without a DLQ, confirm with the user whether `MaximumRetryAttempts: 0` + DLQ or `MaximumRetryAttempts: 1` is preferred.

### `LAMBDA-008` — VPC-Attached Lambda Missing S3/DynamoDB Gateway Endpoint
- Check whether `VpcConfig` imports a shared VPC (`Fn::ImportValue`, `ec2.Vpc.fromLookup`, `ssm.StringParameter`) managed in a separate networking repository/stack.
- Check function code for `@aws-sdk/client-s3`, `@aws-sdk/client-dynamodb`, `boto3.client('s3')`, `boto3.resource('dynamodb')` calls. If the VPC lives in the same repo, adding `vpc.addGatewayEndpoint(...)` is **`SAFE`** ($0/hr, $0/GB). If the VPC is external and already provides Gateway Endpoints, classify **`KEEP / SUPPRESS`**.

---

## Networking (`VPC-*`)

### `VPC-001` — NAT Gateways in Non-Prod (`natGateways: 0`) or Multi-AZ NAT in Prod (`natGateways: 1`)
- **Non-Prod (`drop-in`):** Check what runs inside private subnets (`Lambda`, `ECS Fargate`, `RDS`).
  - RDS/ElastiCache inside isolated subnets need zero internet egress.
  - Workloads calling only S3/DynamoDB work with free Gateway Endpoints (`natGateways: 0`).
  - Workloads calling external HTTPS APIs (Stripe, GitHub, Auth0) or pulling ECR images without ECR Interface Endpoints need either public subnets (`assignPublicIp: true` with strict Security Groups in dev) or 1 shared NAT Gateway / NAT instance. Flag this clearly in the verdict.
- **Prod Multi-AZ (`advisory`):** Consolidating 3 NAT Gateways -> 1 saves `~$65.70/mo` fixed (`2 x $32.85/mo`), trading single-AZ outbound internet failover and `$0.01/GB` cross-AZ NAT traffic (profitable below ~3.2 TB/mo cross-AZ egress).

### `VPC-002` — Non-Prod Interface VPC Endpoints (`~$7.30/mo` per subnet/AZ)
- Check whether non-prod private subnets have a NAT route or internet route if the Interface Endpoint is gated behind `isProd`. If `VPC-001` removes the NAT Gateway in non-prod, verify compute doesn't lose its only path to SQS/SecretsManager/ECR before removing the Interface Endpoint (or reduce `subnets` on the Interface Endpoint to 1 AZ in non-prod).

---

## Databases (`RDS-*`, `DDB-*`)

### `RDS-001` — Non-Prod Aurora Serverless v2 `MinCapacity: 0`
- Check `EngineVersion` on `AWS::RDS::DBCluster` / CDK `DatabaseCluster`: Aurora auto-pause (`MinCapacity: 0`) requires **Aurora PostgreSQL `13.15+`, `14.12+`, `15.7+`, `16.3+`** or **Aurora MySQL `3.08.0+`**. If an older pinned engine version is used, mark **`NEEDS APP EDIT`** (bump minor engine version alongside `MinCapacity: 0`).
- Check DB client connection timeouts in app config (cold resume from `0` ACU takes ~15 seconds; ensure connection timeout >= 20–30s in dev).

### `RDS-002` (`MultiAZ: false` in Non-Prod), `DDB-001` (`PAY_PER_REQUEST`), `DDB-003` (Disable PITR in Non-Prod)
- When a single template or CDK construct class deploys to both `dev` and `prod`, never hardcode `MultiAZ: false` or `PointInTimeRecoveryEnabled: false` globally for `prod`! Parameterize via `Condition: IsProd` / `!If [IsProd, true, false]` in SAM/CFN or `props.isProd` in CDK so production retains HA and PITR while non-prod saves 44–50%.

### `DDB-002` — DynamoDB GSI `ProjectionType: ALL` -> `KEYS_ONLY` or `INCLUDE`
- Search application code (`src/`, `app/`, `handlers/`) for every `QueryCommand` / `ScanCommand` / `.query(` / `.scan(` specifying `IndexName: '<gsi_name>'`.
- Inspect which attributes are read from `Items` returned by that GSI query:
  - Only partition/sort keys of base table + GSI read -> **`SAFE`** to use `KEYS_ONLY`.
  - A small fixed subset of attributes read (e.g., `status`, `createdAt`, `total`) -> **`SAFE`** with `ProjectionType: INCLUDE` and `NonKeyAttributes: [...]`.
  - Full arbitrary item returned directly to API callers -> **`KEEP / SUPPRESS`** (or refactor caller to `BatchGetItem` if reads are rare relative to writes).
- Note in your summary that CloudFormation updates to an existing GSI's `ProjectionType` require replacing that GSI on deployed stacks.

---

## API, Storage & Secrets (`APIGW-*`, `S3-001`, `EBS-001`, `SEC-001`)

### `APIGW-001` — REST API v1 -> HTTP API v2 (~71% cheaper requests)
Check both IaC and Lambda handler source code:
- **IaC / cross-stack features:** Confirm no external stack attaches WAFv2, API Keys / Usage Plans, Private VPC endpoints, Resource Policies, Request Body JSON Schema Validators, VTL mapping templates, or X-Ray active tracing on the API Gateway stage.
- **Lambda handler event shape:** REST API v1 sends payload format `1.0` (`event.httpMethod`, `event.path`, `event.multiValueHeaders`), whereas HTTP API v2 defaults to payload format `2.0` (`event.requestContext.http.method`, `event.rawPath`, `cookies` array).
  - If handlers use frameworks supporting v2 (`aws-lambda-powertools`, Mangum, Serverless Express, Hono) or if you set `PayloadFormatVersion: '1.0'` on the HTTP API integration, migration is seamless. Otherwise classify **`NEEDS APP EDIT`** and update handler event parsing or specify `PayloadFormatVersion: '1.0'`.

### `S3-001` — S3 Lifecycle (`AbortIncompleteMultipartUpload` & `NoncurrentVersionExpiration`)
- `AbortIncompleteMultipartUpload` (`7` days) is universally **`SAFE`** across all buckets.
- For versioned buckets (`NoncurrentVersionExpiration`), check if the bucket stores immutable audit trails, Terraform/CloudFormation state backups, or legal holds (`ObjectLockEnabled: true`) where expiring old versions after 30–90 days violates retention policy (or transition noncurrent versions to Glacier Instant Retrieval at `$0.004/GB-mo` first).

### `EBS-001` — `gp2` -> `gp3` (20% cheaper + 3,000 free baseline IOPS)
- **`SAFE`** drop-in for all volumes `<= 1,000 GB` (`gp3` baseline `3,000 IOPS` and `125 MB/s` always equals or exceeds `gp2`'s `3 IOPS/GB`).
- Only if `Size > 1000` GB (where `gp2` provisioned `3 * Size` IOPS up to `16,000`), check whether the workload needs `> 3,000` IOPS and set `Iops` explicitly on `gp3`.

### `SEC-001` — Static `AWS::SecretsManager::Secret` -> SSM Parameter Store (`$0.40/mo` -> `$0.00/mo`)
Search application code and IAM policies referencing the secret ARN or name:
- Check how the app fetches the secret:
  - **Resolved at deploy/container start via ECS `secrets` or Lambda Extension / SDK:** Check whether the app calls `secretsmanager:GetSecretValue` (`GetSecretValueCommand` / `get_secret_value`). Migrating to SSM `SecureString` requires switching SDK calls to `ssm:GetParameter` (`WithDecryption: true`) and IAM permissions to `ssm:GetParameter` -> classify **`NEEDS APP EDIT`** and list those exact files.
  - Check payload size (`<= 4 KB` for SSM Standard tier) and call rate (`<= 40 TPS` account/region shared limit unless cached in memory on cold start).
  - Note: CloudFormation `AWS::SSM::Parameter` does not natively create `SecureString` parameters (only `String` / `StringList`); in CDK/SAM, secrets are typically written to SSM `SecureString` via CLI/CI once and referenced via `{{resolve:ssm-secure:/path}}` or `ssm.StringParameter.fromSecureStringParameterAttributes(...)`. Explain this clearly before patching.
