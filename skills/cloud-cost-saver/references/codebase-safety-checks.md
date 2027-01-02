# Codebase Safety-Check Playbook (`cloud-cost-saver` Findings)

Consult the matching rule section below during **Step 3** of `cloud-cost-saver` to verify `finding.safety_checks` against application and IaC source code before recommending an automated patch.

---

## Containers, Cache, Search & Registry (`ECS-*`, `ECR-001`, `CACHE-001`)

### `ECS-001` — Switch ECS Fargate TaskDefinition from `X86_64` to `ARM64` (~20% off compute)
Inspect every container image referenced in `ContainerDefinitions` (`Dockerfile`, CI build workflows, CDK `ContainerImage.fromAsset` / `fromRegistry`):
- **First-party `Dockerfile`s:** Check `FROM` base images (official `node`, `python`, `golang`, `rust`, `alpine`, `debian`, `amazonlinux:2023`, and `distroless` publish multi-arch `linux/arm64` manifests). Scan `RUN` commands for hardcoded `amd64` / `x86_64` binary `curl`/`wget` URLs or `apt` repos.
- **CDK `DockerImageAsset` / CI builds:** In AWS CDK on Apple Silicon or x86 builders, set `platform: ecrAssets.Platform.LINUX_ARM64` alongside `runtimePlatform: { cpuArchitecture: ecs.CpuArchitecture.ARM64, operatingSystemFamily: ecs.OperatingSystemFamily.LINUX }` so `cdk synth` / `cdk deploy` builds the `arm64` image automatically. In GitHub Actions, check `docker/build-push-action` `platforms: linux/arm64` (or `linux/amd64,linux/arm64`).
- **Sidecars:** Verify Datadog (`public.ecr.aws/datadog/agent`), Fluent Bit (`aws-for-fluent-bit`), Envoy, or OpenTelemetry (`aws-otel-collector`) image tags are multi-arch (avoid legacy `-amd64` pinned tags).

### `ECS-002` — Non-Prod ECS Fargate On-Demand -> `FARGATE_SPOT` (~70% off compute)
- Check application startup/shutdown code and `Dockerfile` `ENTRYPOINT` (`exec` form `["node", "server.js"]` rather than shell form so PID 1 receives `SIGTERM`).
- Confirm the HTTP server / worker traps `SIGTERM` and drains in-flight requests within `StopTimeout` (default `30s`, configurable up to `120s` on `ContainerDefinition`) during 2-minute Spot interruption notices.
- For shared `staging` stacks needing zero cold-interruption risk, recommend a mixed strategy: `{ capacityProvider: 'FARGATE', base: 1, weight: 0 }, { capacityProvider: 'FARGATE_SPOT', weight: 4 }`.

### `ECR-001` — ECR Repository Image Lifecycle Policy (50–90% off `$0.10/GB-mo` image bloat)
- Check CI/CD deployment scripts and rollback runbooks to confirm how many historical tagged releases need to stay cached in ECR (typically `15–30` tagged images + `7` days for untagged build layers).
- Expiring `untagged` images after `7` days is universally **`SAFE`**. If compliance requires retaining `prod-*` release tags longer, add a higher-priority `tagPrefixList: ['prod-']` rule before the catch-all `maxImageCount` rule.

### `CACHE-001` — Non-Prod ElastiCache / OpenSearch Single-Node & Graviton (`r7g` / `m7g` / `t4g`)
- **Non-Prod Multi-AZ / Multi-Node (`drop-in`):**
  - Always gate via `isProd` (`numCacheClusters: isProd ? 2 : 1`, `automaticFailoverEnabled: isProd`, `multiAzEnabled: isProd` for ElastiCache; `dataNodes: isProd ? 3 : 1`, `masterNodes: isProd ? 3 : 0`, `zoneAwareness: { enabled: isProd }` for OpenSearch) so production HA is preserved.
  - For OpenSearch single-node dev domains, check application index creation scripts / mappings: set `index.number_of_replicas: 0` in non-prod so cluster health stays `green` instead of `yellow` with unassigned replica shards.
- **Legacy x86 -> Graviton Node Families (`advisory`):**
  - Check pinned `EngineVersion`: ElastiCache Graviton requires **Redis `>= 5.0.6`** (or Valkey) / **Memcached `>= 1.5.16`**; OpenSearch Graviton requires **OpenSearch `1.0+`** or **Elasticsearch `7.9+`**. If an older version is pinned, mark **`NEEDS APP EDIT`** to upgrade engine version alongside the node type.

---

## Compute, Event Streams & Logging (`LAMBDA-*`, `SFN-001`, `CW-*`)

### `LAMBDA-002` — Switch Lambda Architecture from `x86_64` to `arm64` (20% off compute)
Inspect the function's handler directory, build manifest, and layers:
- **Node.js (`package.json`, lockfiles):** Pure JS/TS and AWS SDK v3 packages are `arm64`-safe. Check for native N-API / `node-gyp` addons (`sharp`, `bcrypt`, `canvas`, `sqlite3`, `better-sqlite3`, `@prisma/client`, `datadog-lambda-js`). If present, verify the build step bundles `linux-arm64` binaries (e.g., `esbuild`/SAM `--use-container` on `arm64` or Prisma `binaryTargets = ["native", "linux-arm64-openssl-3.0.x"]`).
- **Python (`requirements.txt`, `pyproject.toml`, `Pipfile`):** Pure Python is `arm64`-safe. If C/Rust wheels are used (`numpy`, `pandas`, `psycopg2-binary`, `cryptography`, `pydantic-core`, `orjson`, `pillow`), verify `sam build` or Docker bundling targets `arm64` (`manylinux_2_17_aarch64`) rather than pre-vendored `x86_64` `.so` files.
- **Rust / Go (`Cargo.toml`, `go.mod`, `Makefile`):** Check cross-compilation targets (`aarch64-unknown-linux-gnu` / `cargo lambda build --arm64` or `GOARCH=arm64` with `provided.al2023`). Mark `NEEDS APP EDIT` if build scripts hardcode `x86_64` / `GOARCH=amd64`.
- **Container Lambdas (`Dockerfile`):** Check `FROM` base images (e.g., `public.ecr.aws/lambda/python:3.12-arm64` or `--platform=linux/arm64`) and any `curl`/`apt` binary downloads inside `RUN` steps that hardcode `amd64` / `x86_64`.
- **Lambda Layers (`Layers` property):** Check hardcoded layer ARNs (e.g., AWS Insights, Powertools, Datadog, OpenTelemetry) — many third-party layer ARNs embed `-Arm64` or distinct version numbers per architecture.

### `LAMBDA-010` — Lambda `EventSourceMapping` Batching (`BatchSize > 1`) & Free `FilterCriteria`
Inspect the consumer Lambda handler source code:
- **Raising `BatchSize` from `1` to `10` (SQS) / `100` (Kinesis/DynamoDB):**
  - Check how the handler iterates `event.Records` and handles errors. If a single record throws an uncaught error without partial batch responses, the entire batch retries!
  - If the handler does not yet return `{ batchItemFailures: [{ itemIdentifier: record.messageId }] }` (or `eventSourceARN` sequence numbers for Streams, or AWS Powertools `BatchProcessor`), classify **`NEEDS APP EDIT`** and add partial batch failure reporting alongside `FunctionResponseTypes: [ReportBatchItemFailures]`.
- **Adding `FilterCriteria` (`$0.00` pre-invocation filtering):**
  - Look at the first 20 lines of the record loop in the handler: if the handler immediately skips events (e.g., `if (record.eventName !== 'INSERT') continue;` or `if (body.type !== 'ORDER_PAID') return;`), hoist that exact predicate into `FilterCriteria.Filters` (**`SAFE`**!). If every message on the queue/stream is genuinely processed, `FilterCriteria` is unnecessary — classify **`KEEP / SUPPRESS`** if `BatchSize` is already `> 1`.

### `SFN-001` — Step Functions `STANDARD` (`$25/1M`) -> `EXPRESS` (`$1/1M` + duration, up to 90%+ off)
Inspect the State Machine ASL definition (`*.asl.json`, `*.asl.yaml`, or CDK `sfn.Chain` constructs) and invoked task handlers:
1. **Duration `< 5 minutes` (`300s`):** Sum worst-case task timeouts, retry backoffs, and `Wait` states. If total execution can exceed 5 minutes, classify **`KEEP / SUPPRESS`** (`EXPRESS` hard-caps at 5 minutes).
2. **Unsupported `STANDARD`-only integrations:** Check for `.waitForTaskToken` human/async callbacks or `.sync` job integrations (`batch:submitJob.sync`, `glue:startJobRun.sync`, `ecs:runTask.sync`, `eks:runJob.sync`; note nested `states:startExecution.sync:2` IS supported). If used, classify **`KEEP / SUPPRESS`**.
3. **Execution history & idempotency:** Check if callers call `DescribeExecution` / `GetExecutionHistory` polling APIs (unsupported on `EXPRESS`; use `StartSyncExecution` or CloudWatch Logs instead) and confirm task handlers are idempotent under `EXPRESS` at-least-once semantics.

### `LAMBDA-001`, `CW-001`, `CW-002` — Explicit Log Groups & Log Retention (`14`–`30` days)
- Check repository compliance docs, `AGENTS.md`, or comments near existing `AWS::Logs::LogGroup` resources for regulatory audit windows (SOC2/HIPAA/PCI).
- For `LAMBDA-001`, check whether the function sets a custom `FunctionName`; ensure the new `AWS::Logs::LogGroup` matches `/aws/lambda/${FunctionName}` (or sets `LoggingConfig.LogGroup` directly on the Lambda resource so no name drift is possible).

### `CW-003` — CloudWatch Logs `INFREQUENT_ACCESS` Class (50% off ingestion)
`INFREQUENT_ACCESS` does **not** support real-time CloudWatch features or KMS customer-managed keys. Search the template and sibling stacks for references to the Log Group logical ID or name:
- `AWS::Logs::MetricFilter` -> if present, classify **`KEEP / SUPPRESS`** (`# cloud-cost-saver-ignore: CW-003 -- uses MetricFilter`).
- `AWS::Logs::SubscriptionFilter` (forwarding to Kinesis, Firehose, OpenSearch, Datadog/Splunk Lambda) -> if present, classify **`KEEP / SUPPRESS`**.
- `KmsKeyId` on the `AWS::Logs::LogGroup` -> `INFREQUENT_ACCESS` rejects KMS CMKs; if KMS encryption is required, classify **`KEEP / SUPPRESS`**.
- Data Protection policies (`DataProtectionPolicy`) or CloudWatch Anomaly Detectors / Live Tail operational runbooks -> if used, classify **`KEEP / SUPPRESS`**.
- If logs are only queried ad-hoc via CloudWatch Logs Insights, classify **`SAFE`**.

### `LAMBDA-004` & `LAMBDA-008` — Async Retries & VPC Gateway Endpoints
- **`LAMBDA-004`:** Check how the function is invoked and whether `DestinationConfig.OnFailure` or `DeadLetterConfig` retains failed events for replay before setting `MaximumRetryAttempts: 0`.
- **`LAMBDA-008`:** `cloud-cost-saver` automatically skips `LAMBDA-008` when sibling `cdk.out/*.template.json` stacks define S3/DynamoDB Gateway Endpoints or when `VpcConfig` imports an external VPC. When `LAMBDA-008` fires on a self-contained stack calling S3/DynamoDB, adding `vpc.addGatewayEndpoint(...)` is **`SAFE`** (`$0/hr`, `$0/GB`).

---

## Networking, Edge & Load Balancers (`VPC-*`, `CF-001`, `ELB-001`)

### `VPC-001`, `VPC-002`, `VPC-003` — NAT Gateways, Interface Endpoints & Public IPv4
- **`VPC-001`:** In non-prod, verify whether private-subnet workloads call external internet APIs (use public subnets with strict Security Groups or 1 shared NAT / `fck-nat` instance if needed); workloads using only S3/DynamoDB work with free Gateway Endpoints (`natGateways: 0`). In prod, 1 shared NAT saves `~$32.85/mo` per extra AZ below ~3.2 TB/mo cross-AZ egress.
- **`VPC-002`:** Verify private subnets keep an alternative route to AWS APIs in non-prod before gating Interface VPC Endpoints behind `isProd` (or limit `subnets` to 1 AZ in non-prod).
- **`VPC-003`:** Delete unattached `AWS::EC2::EIP` resources if unreferenced in DNS/allowlists; set `PubliclyAccessible: false` on RDS when clients connect inside the VPC or via SSM Session Manager port-forwarding.

### `VPC-004` — VPC Flow Logs (`cloud-watch-logs` `$0.50/GB` -> `s3` `$0.05/GB`, or Disable in Non-Prod)
- **Non-Prod (`drop-in`):** Gate `AWS::EC2::FlowLog` behind `Condition: IsProd` / `if (props.isProd)` unless the stack specifically tests network flow-log ingestion.
- **Prod (`drop-in`):** Search the repo for `AWS::Logs::MetricFilter` or `AWS::Logs::SubscriptionFilter` attached to the Flow Log's CloudWatch Log Group. If none exist, switching `LogDestinationType` to `s3` with `FileFormat: parquet` and `HiveCompatiblePartitions: true` cuts vended ingestion by ~89% (`$0.50/GB -> $0.05/GB`) and compresses storage ~80% for Athena queries (**`SAFE`**).

### `CF-001` — Non-Prod CloudFront `PriceClass_100` & Non-Prod WAFv2 WebACLs
- **CloudFront `PriceClass_100` (`drop-in`):** Always **`SAFE`** in non-prod (`PriceClass_100` never geo-blocks APAC/LATAM testers; it simply serves requests from NA/EU edge POPs at `$0.085/GB` instead of `$0.11–$0.12/GB`). Gate via `isProd ? PriceClass.PRICE_CLASS_ALL : PriceClass.PRICE_CLASS_100`.
- **Non-Prod `AWS::WAFv2::WebACL` (`advisory`, `$5.00 + $1.00/rule` fixed):** Check if automated security/E2E tests in `staging` assert WAF `403` block rules. If not, gate `AWS::WAFv2::WebACL` and `AWS::WAFv2::WebACLAssociation` behind `isProd` (`SAFE` in `dev`/ephemeral PR stacks).

### `ELB-001` — Classic Load Balancers (`$18.25/mo`) & Redundant Non-Prod ALBs (`~$16.43/mo`)
- **Classic Load Balancer:** HTTP/HTTPS listeners migrate to ALB; raw TCP/SSL Layer-4 listeners migrate to NLB.
- **Redundant Non-Prod ALBs:** Consolidate multiple microservices onto 1 shared non-prod `ApplicationListener` with distinct host/path `ListenerRule` priorities, or replace Lambda-only non-prod ALBs with HTTP API v2 / Function URLs (`$0.00/mo` idle).

---

## Databases (`RDS-*`, `DDB-*`)

### `RDS-001` & `RDS-002` — Non-Prod Aurora Auto-Pause (`MinCapacity: 0`) & Non-Prod `MultiAZ: false`
- **`RDS-001`:** Verify `EngineVersion` supports Serverless v2 auto-pause (Aurora PostgreSQL `13.15+`, `14.12+`, `15.7+`, `16.3+` or Aurora MySQL `3.08.0+`) and dev DB client connection timeouts exceed 15–20s.
- **`RDS-002`:** Parameterize `MultiAZ` via `!If [IsProd, true, false]` or `multiAz: isProd` so production retains synchronous HA failover while non-prod saves 50%.

### `RDS-003` — RDS `gp2` -> `gp3` Storage, Free 7-Day Non-Prod Performance Insights & 7-Day Dev Backups
- **`StorageType: gp2` -> `gp3` (`drop-in`, ~30.4% off):** **`SAFE`** for volumes `<= 1,000 GB` (`gp3` provides 3,000 baseline IOPS / 125 MiB/s vs `gp2`'s 3 IOPS/GB; note MariaDB/MySQL `< 400 GB` and Postgres `< 400 GB` still cut per-GB cost from `$0.115` to `$0.08/GB-mo`). For `> 1,000 GB`, check if custom `Iops` > 3,000 should be specified.
- **Non-Prod `PerformanceInsightsRetentionPeriod: 7` & `BackupRetentionPeriod: 7`:** Parameterize via `isProd` so `prod` retains 31–731 day PI / 30–35 day backups while `non-prod` uses the `$0.00/mo` free 7-day PI tier and 1–7 day backups.

### `RDS-004` — Managed RDS / Aurora x86 -> Graviton (`db.t4g` / `db.m7g` / `db.r7g`, 10–20% off)
- Managed RDS runs the database engine wholly on AWS-managed OS images—application SQL queries and wire protocols (Postgres/MySQL/MariaDB) are 100% architecture-transparent!
- Check pinned `EngineVersion` in IaC:
  - **`db.m7g` / `db.r7g` (Graviton3):** Requires **PostgreSQL `>= 13.10 / 14.7 / 15.2 / 16.1`**, **MySQL `>= 8.0.32`**, **MariaDB `>= 10.6.12`**, **Aurora PostgreSQL `>= 14.9 / 15.4`**, or **Aurora MySQL `>= 3.04`**.
  - **`db.t4g` / `db.m6g` / `db.r6g` (Graviton2):** Supports **PostgreSQL `>= 12.5`**, **MySQL `>= 8.0.23`**, **MariaDB `>= 10.4.18`**.
  - If an older minor version is pinned, classify **`NEEDS APP EDIT`** (bump minor `EngineVersion` or target `db.m6g`/`db.r6g` first).

### `DDB-001`, `DDB-002`, `DDB-003` — DynamoDB Billing, GSI Projections & Non-Prod PITR
- **`DDB-001` & `DDB-003`:** Use `PAY_PER_REQUEST` (`$0/mo` idle) and gate `PointInTimeRecoveryEnabled` via `isProd`.
- **`DDB-002` (`ProjectionType: ALL`):** Search application `Query`/`Scan` calls targeting `IndexName` to verify whether `KEYS_ONLY` or `INCLUDE` covers all read attributes (note: changing an existing GSI's projection requires GSI replacement).

---

## Storage, Queues, Streams, API & Security (`S3-*`, `EBS-001`, `EFS-001`, `SQS-001`, `KIN-001`, `APIGW-*`, `KMS-001`, `SEC-001`)

### `S3-001` & `S3-002` — S3 Lifecycle Hygiene & S3 KMS Bucket Keys (up to 99% off KMS calls)
- **`S3-001`:** `AbortIncompleteMultipartUpload` (`7` days) is universally **`SAFE`**. Check audit/ObjectLock rules before expiring noncurrent versions on compliance buckets.
- **`S3-002` (`BucketKeyEnabled: true`):** Search IAM policies and KMS `KeyPolicy` statements in the repo for `kms:EncryptionContext:aws:s3:arn`. With S3 Bucket Keys enabled, the encryption context ARN becomes the **bucket ARN** (`arn:aws:s3:::my-bucket`) instead of the object ARN (`arn:aws:s3:::my-bucket/prefix/*`). If no object-prefix encryption-context condition exists, enabling `BucketKeyEnabled: true` is **`SAFE`**; if one exists, update the condition to the bucket ARN (**`NEEDS APP EDIT`**).

### `EBS-001` & `EFS-001` — EBS `gp3` & EFS IA Lifecycle / Non-Prod Throughput
- **`EBS-001`:** **`SAFE`** drop-in for all `gp2` volumes `<= 1,000 GB`.
- **`EFS-001`:** Adding `TransitionToIA: AFTER_30_DAYS` + `TransitionToPrimaryStorageClass: AFTER_1_ACCESS` is **`SAFE`** (cuts cold storage `$0.30 -> $0.016/GB-mo` while promoting re-accessed files back to Standard so frequently re-read files don't pay repeated `$0.01/GB` IA read fees). Gate `ThroughputMode: provisioned` (`$6.00/MB/s-mo`) behind `isProd`, using `bursting` or `elastic` in `non-prod`.

### `SQS-001` & `KIN-001` — SQS Long Polling / KMS Reuse & Non-Prod Kinesis Right-Sizing
- **`SQS-001`:**
  - `ReceiveMessageWaitTimeSeconds: 20` is **`SAFE`** with default AWS SDK v2/v3 HTTP socket timeouts (`>= 50s`); check custom worker HTTP clients to ensure socket timeout `> 20s` (or worker `WaitTimeSeconds` override).
  - `KmsDataKeyReusePeriodSeconds: 3600–86400` is **`SAFE`** unless strict security policies mandate `< 5 min` KMS revocation propagation.
- **`KIN-001`:** Confirm non-prod write throughput stays under `1 MB/s` / `1,000 records/s` (1 shard capacity), then gate higher `ShardCount` or `ON_DEMAND` mode behind `isProd` (`SAFE`, saving `$10.95/mo` per extra shard or `$47.45/mo` vs idle `ON_DEMAND`).

### `APIGW-001`, `APIGW-002`, `KMS-001`, `SEC-001` — API Gateway, KMS CMKs & Secrets Manager
- **`APIGW-001` & `APIGW-002`:** Check cross-stack REST-only features and Lambda payload format `2.0` vs `1.0` before migrating REST API -> HTTP API v2; disable stage `CacheClusterEnabled` in non-prod via `isProd`.
- **`KMS-001` (`$1.00/mo` CMK -> `$0.00/mo` AWS-managed encryption):** Check whether external AWS accounts decrypt objects/messages encrypted by this key, whether compliance mandates independent key deletion (`ScheduleKeyDeletion`) or custom key policy `Deny` conditions, or whether the key is already deployed decrypting persistent production data (replacing an existing KMS key on stateful S3/RDS/DynamoDB resources requires data re-encryption or keeping the key in `prod` while avoiding dedicated CMKs in ephemeral `non-prod` stacks).
- **`SEC-001` (`$0.40/mo` Secret -> `$0.00/mo` SSM `SecureString`):** Check runtime `secretsmanager:GetSecretValue` SDK calls and IAM policies (`NEEDS APP EDIT` to switch to `ssm:GetParameter` with `WithDecryption: true`, payload `<= 4 KB`, cached on cold start).
