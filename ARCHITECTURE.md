# Architecture — Project Strata

> **North Star Architecture for AMI Lifecycle Management**
>
> _This document describes what we are building and why. It is intended for software engineers implementing the system and compliance engineers validating that it meets control requirements._
>
> _DRAFT — March 2026_

---

## Table of Contents

- [1. The Problem](#1-the-problem)
- [2. Design Principles](#2-design-principles)
- [3. System Overview](#3-system-overview)
- [4. Hub-and-Spoke Account Model](#4-hub-and-spoke-account-model)
- [5. Pipeline Stages](#5-pipeline-stages)
  - [5.1 Build](#51-build)
  - [5.2 Scan](#52-scan)
  - [5.3 Register](#53-register)
  - [5.4 Deploy](#54-deploy)
  - [5.5 Retire](#55-retire)
- [6. Datalake Architecture](#6-datalake-architecture)
- [7. Orchestration — Temporal](#7-orchestration--temporal)
- [8. Data Model](#8-data-model)
- [9. Query Patterns](#9-query-patterns)
- [10. Security Architecture](#10-security-architecture)
- [11. Multi-Cloud Strategy](#11-multi-cloud-strategy)
- [12. Observability](#12-observability)
- [13. Compliance Traceability](#13-compliance-traceability)
- [14. Incident Response — Image Compromise](#14-incident-response--image-compromise)
- [15. Technology Choices](#15-technology-choices)
- [16. Deployment Topology](#16-deployment-topology)
- [17. Disaster Recovery](#17-disaster-recovery)
- [18. POC → Production Roadmap](#18-poc--production-roadmap)

---

## 1. The Problem

Today, our EKS clusters rely on Karpenter to automatically select AMIs. This works operationally — nodes come up, workloads run — but it creates a compliance blind spot. We cannot answer basic questions that auditors across SOX, SOC 2, ISO 27001, and Cyber Essentials routinely ask:

- What was running in production on February 15th, and what vulnerabilities did it have?
- When did we become aware of CVE-2025-XXXX, and how long did it take to remediate across the fleet?
- Who approved the AMI that is currently running on this node?
- Can you prove that no single person built, approved, and deployed this image?

Without a system that records the full lifecycle of every machine image — from source code commit through retirement — these questions are unanswerable. Each unanswered question is an audit finding waiting to happen.

> See [compliance-question-bank.md](compliance-question-bank.md) for all 60 questions and [appendix-b-control-mapping.md](appendix-b-control-mapping.md) for the specific controls they satisfy.

---

## 2. Design Principles

These principles constrain every architectural decision. When trade-offs arise, consult this list.

| # | Principle | Rationale |
|---|---|---|
| 1 | **Append-only by default** | Every event the pipeline produces is an immutable record. No updates, no deletes. This satisfies SOX tamper-evidence requirements and gives us the ability to reconstruct fleet state at any historical point. The name "Strata" reflects this — immutable layers deposited over time. |
| 2 | **Open source throughout** | No vendor lock-in to cloud-native services. PostgreSQL over DynamoDB, Kafka over Kinesis, Trino over Athena, Vault over AWS Secrets Manager. We can run anywhere. |
| 3 | **Pipeline-as-code** | The pipeline configuration *is* the documented operating procedure. Packer templates, Temporal workflow definitions, and quality gate configurations are versioned in Git and reviewed via PR. If it's not in the repo, it doesn't exist. |
| 4 | **Producers and consumers are separated** | Build accounts produce images. Spoke accounts consume them. Nobody does both. This enforces segregation of duties architecturally, not just procedurally. |
| 5 | **Evidence is a first-class output** | The pipeline doesn't just produce AMIs — it produces compliance evidence. SBOMs, scan results, approval records, and deployment events are as important as the image itself. |
| 6 | **Queryable at any timescale** | Real-time (what's running now?), recent historical (what changed this week?), and deep historical (what was the fleet state 18 months ago?) must all be answerable from the same system. |
| 7 | **Durable orchestration** | Workflows must survive infrastructure failures. If a scan worker dies mid-execution, the workflow picks up where it left off. Temporal gives us exactly-once semantics and full replay capability. |

---

## 3. System Overview

```mermaid
flowchart TB
    subgraph Developers["Engineers / CI"]
        PR["Pull Request<br/>to AMI repo"]
    end

    subgraph Hub["Hub Account — Build & Governance"]
        direction TB

        subgraph Build["① Build Stage"]
            Packer["Packer"]
            Syft["syft — SBOM"]
            BuildLog["Build Log"]
        end

        subgraph Scan["② Scan Stage"]
            Grype["Grype / Trivy"]
            CIS["CIS Benchmark"]
            TH["truffleHog — Secrets"]
            QG["Quality Gate"]
            Sign2["cosign — Sign"]
        end

        subgraph Register["③ Register Stage"]
            Approve["AwaitApproval<br/>(SoD enforced)"]
            PG["PostgreSQL<br/>Metadata Store"]
            Kafka["Kafka<br/>Event Stream"]
            S3P["S3 Parquet<br/>Datalake (Object Lock)"]
        end

        subgraph Orchestrator["Orchestration"]
            Temporal["Temporal Server"]
            Workers["Temporal Workers"]
        end

        subgraph Query["Query Layer"]
            Trino["Trino"]
            API["Strata API"]
            Dash["Dashboard"]
        end

        subgraph Governance["Governance Workflows"]
            CVEWatch["CVEWatchWorkflow"]
            AccessReview["AccessReviewWorkflow"]
            IntegrityCheck["IntegrityVerification"]
        end
    end

    subgraph Spokes["Spoke Accounts — Consume Only (SCP enforced)"]
        direction LR
        subgraph Spoke1["AWS Account — Prod"]
            EKS1["EKS + Karpenter"]
            ASG1["ASGs"]
        end
        subgraph Spoke2["AWS Account — Staging"]
            EKS2["EKS + Karpenter"]
        end
        subgraph Spoke3["AWS Account — Dev"]
            EKS3["EKS + Karpenter"]
        end
    end

    subgraph Retire["⑤ Retire"]
        EOL["EOL Tracker"]
        Deprecate["Deprecation<br/>Enforcer"]
    end

    PR --> Temporal
    Temporal --> Build
    Build --> Scan
    Scan -->|"Pass + Sign"| Register
    Scan -->|Fail| Reject["❌ Rejected"]
    Register -->|"④ Deploy<br/>Verify signature → share to spokes"| Spokes
    Spokes -.->|Fleet state events| Kafka
    Kafka --> S3P
    PG --> Trino
    S3P --> Trino
    Trino --> Dash
    Register --> Retire

    style Hub fill:#f0f4f8,stroke:#2E75B6
    style Reject fill:#C0392B,color:#fff
```

The system is a **five-stage pipeline** (Build → Scan → Register → Deploy → Retire) orchestrated by **Temporal**, with all metadata flowing into an **append-only datalake** queryable via **Trino**. The pipeline runs in a dedicated **hub account**. Spoke accounts only consume pre-approved images.

---

## 4. Hub-and-Spoke Account Model

```mermaid
flowchart LR
    subgraph Hub["Hub Account<br/>(Build + Governance)"]
        Pipeline["Strata Pipeline"]
        Registry["Image Registry<br/>+ Metadata"]
    end

    Hub -->|"Share approved AMIs<br/>via RAM / cross-account"| S1
    Hub -->|"Share approved AMIs"| S2
    Hub -->|"Share approved AMIs"| S3
    Hub -->|"Share approved AMIs"| S4

    subgraph S1["Prod Account"]
        P1["Can launch<br/>approved AMIs only"]
    end
    subgraph S2["Staging Account"]
        P2["Can launch<br/>approved AMIs only"]
    end
    subgraph S3["Dev Account"]
        P3["Can launch<br/>approved AMIs only"]
    end
    subgraph S4["Other Accounts"]
        P4["Can launch<br/>approved AMIs only"]
    end

    S1 -.->|"Fleet state telemetry"| Hub
    S2 -.->|"Fleet state telemetry"| Hub
    S3 -.->|"Fleet state telemetry"| Hub
    S4 -.->|"Fleet state telemetry"| Hub

    style Hub fill:#1B2A4A,color:#fff
```

**Why hub-and-spoke?**

The model enforces several compliance controls architecturally rather than relying on policy alone:

- **Segregation of duties (SOX):** The hub builds and approves images. Spokes consume them. No spoke account has permission to build or modify images. No single account controls both production and approval.
- **Controlled software installation (ISO 27001 A.8.19):** Spokes can only run images that passed the pipeline. There is no mechanism for an engineer to launch an ad-hoc, unscanned image in a spoke account.
- **Environment separation (ISO 27001 A.8.31):** Build, staging, and production are separate AWS accounts with separate IAM boundaries. The pipeline manages promotion across environments.
- **Asset inventory (ISO 27001 A.5.9):** The hub's metadata registry is the single source of truth for every image across every spoke. There is no "shadow IT" of untracked images.

**Spoke account constraints:**

The hub-and-spoke model uses both **preventive** and **detective** controls in defence-in-depth:

```mermaid
flowchart TD
    Launch["Instance launch<br/>attempt in spoke"]
    Launch --> SCP{"SCP Check:<br/>AMI tagged<br/>strata:approved=true?"}
    SCP -->|"Tag present"| IAM{"IAM Check:<br/>ec2:RunInstances<br/>permitted?"}
    SCP -->|"Tag missing"| Deny["❌ Blocked by SCP<br/>(cannot launch)"]
    IAM -->|"Permitted"| Run["✅ Instance launches"]
    IAM -->|"Denied"| Deny2["❌ Blocked by IAM"]
    Run --> Recon["Detective: Reconciliation<br/>loop checks registry"]
    Recon -->|"AMI deprecated<br/>since launch"| Drift["⚠️ Drift alert"]

    style Deny fill:#C0392B,color:#fff
    style Deny2 fill:#C0392B,color:#fff
    style Run fill:#27AE60,color:#fff
```

**Preventive controls (cannot be bypassed):**
- **Service Control Policy (SCP):** An SCP on all spoke accounts restricts `ec2:RunInstances` to AMIs carrying the tag `strata:approved=true`. The pipeline sets this tag when an AMI is approved and removes it when an AMI is deprecated. This makes it architecturally impossible to launch an unapproved image — the API call fails before the instance is created.
- **IAM restrictions:** Spoke accounts have no IAM permissions to call `ec2:CreateImage`, `ec2:RegisterImage`, or `ec2:ImportImage`. They cannot create or import images, only consume approved ones.
- **Karpenter constraints:** Karpenter `EC2NodeClass` `amiSelectorTerms` are updated by the pipeline to reference only `APPROVED` AMI IDs. Karpenter cannot select an AMI outside this set.

**Detective controls (catch edge cases):**
- A reconciliation job runs continuously (every 5 minutes), comparing running instances against the registry and alerting on drift. This catches cases where an AMI was approved at launch time but has since been deprecated.
- Fleet state telemetry flows from every spoke account back to the hub, ensuring visibility even if an instance was launched before the SCP was fully propagated.

---

## 5. Pipeline Stages

### 5.1 Build

```mermaid
flowchart LR
    Trigger["Build Trigger<br/>(PR merge / schedule / manual)"]
    Trigger --> Temporal1["Temporal Workflow<br/>StartBuildWorkflow"]
    
    subgraph Build["Build Activity"]
        direction TB
        Base["Select base image<br/>(approved golden AMI)"]
        Base --> Packer["Packer build<br/>(from Git-versioned template)"]
        Packer --> SBOM["syft scan<br/>(generate SBOM)"]
        SBOM --> Upload["Upload artefacts<br/>(AMI ID, SBOM, build log)"]
    end
    
    Temporal1 --> Build
    Build --> Meta["Write build metadata<br/>to PostgreSQL + Kafka"]

    style Temporal1 fill:#2E75B6,color:#fff
```

**Inputs:**
- Git commit SHA triggering the build
- Packer template (versioned in the repo)
- Base AMI reference (must itself be a registered, approved golden image tracked in `BASE_IMAGE_INVENTORY` with status ≠ `EOL`)
- Build parameters (region, instance type, etc.)

**Outputs:**
- AMI ID (registered in the build account)
- SBOM in CycloneDX format (generated by syft)
- Build log (stdout/stderr from Packer, stored immutably)
- Build metadata record written to PostgreSQL
- Build attestation (in-toto format, linking inputs to outputs for later verification)

**Key properties:**
- The build environment is **ephemeral** — a temporary EC2 instance or CodeBuild container spun up for the build and destroyed afterward. No persistent build servers that accumulate state.
- All dependencies are fetched from **approved internal mirrors**, not public registries. The Packer template specifies internal apt/yum repo URLs.
- **No secrets are baked into the image.** Build-time credentials are injected via Vault and never persist beyond the build session. The SBOM and scan stage verify this.
- The build record captures the **identity** of the initiator (human or service account), the Packer template version, and the Git commit SHA, creating an unbroken chain of custody.

**For compliance engineers:** This stage produces the evidence for SOX change management (every build is a documented, authorised change), SOC 2 CC8.1 (design and develop phase), ISO 27001 A.5.37 (documented operating procedures), and Cyber Essentials secure configuration (hardened baseline).

---

### 5.2 Scan

```mermaid
flowchart LR
    AMI["New AMI<br/>from Build stage"]
    AMI --> Temporal2["Temporal Workflow<br/>ScanWorkflow"]

    subgraph Scan["Scan Activities"]
        direction TB
        Vuln["Vulnerability Scan<br/>(Grype against SBOM)"]
        Vuln --> CIS["CIS Benchmark<br/>(InSpec / Lunar)"]
        CIS --> Secrets["Secrets Detection<br/>(truffleHog)"]
        Secrets --> License["Licence Check<br/>(scancode-toolkit)"]
    end

    Temporal2 --> Scan
    Scan --> Gate{"Quality Gate"}
    Gate -->|"All thresholds met"| Sign["🔏 Sign AMI<br/>(cosign / notation)"]
    Sign --> Pass["✅ PASS<br/>Write scan metadata<br/>+ signature"]
    Gate -->|"Threshold breached"| Fail["❌ FAIL<br/>AMI quarantined"]

    style Gate fill:#E67E22,color:#fff
    style Sign fill:#2E75B6,color:#fff
    style Pass fill:#27AE60,color:#fff
    style Fail fill:#C0392B,color:#fff
```

**What gets scanned:**
- **Vulnerability scan:** Grype (or Trivy) runs against the SBOM, producing a structured list of CVEs with severity, affected package, and available fix version. This runs against the SBOM (not the running image), making it fast and repeatable.
- **CIS benchmark validation:** A hardening profile (e.g., CIS Amazon Linux 2023 Benchmark) is evaluated against the AMI. The scan produces a compliance score and a list of passed/failed checks.
- **Secrets detection:** truffleHog (or detect-secrets) scans the mounted AMI filesystem for accidentally embedded credentials — API keys, SSH private keys, database passwords, cloud credentials. Any finding is an unconditional quality gate failure. The SBOM lists packages but not file contents; this scan fills that gap.
- **Licence compliance:** scancode-toolkit identifies open-source licences in all packages, flagging any that conflict with organisational policy.

**Image signing (post quality gate):**

When all quality gate checks pass, the pipeline cryptographically signs the AMI using [cosign](https://github.com/sigstore/cosign) (from the Sigstore project) or [Notation](https://notaryproject.dev/). The signature attests that this specific image passed the pipeline's scan stage at a specific time, with specific results. The signature and its associated attestation are stored in the metadata registry alongside the scan results.

This is critical because an AMI ID is an identifier, not an integrity proof. Without signing, a compromised hub account or misconfigured sharing rule could allow a tampered image to reach production. The signature provides a cryptographic guarantee that the image in production is the one that passed the quality gate.

**Quality gate rules (configurable per environment):**

| Check | Production Threshold | Staging Threshold |
|---|---|---|
| Critical CVEs | 0 allowed | 0 allowed |
| High CVEs | 0 allowed | ≤ 3 with documented acceptance |
| CIS benchmark score | ≥ 95% | ≥ 90% |
| Embedded secrets | 0 allowed (unconditional) | 0 allowed (unconditional) |
| Licence blocklist | 0 violations | 0 violations |
| SBOM completeness | Must be present | Must be present |

**Quality gate overrides:** In exceptional circumstances (e.g., a critical business deployment where a CVE fix is not yet available), the quality gate can be overridden. Overrides require approval from a security lead, and the override event — including the approver, justification, and associated risk acceptance — is recorded as an immutable record in the datalake. This is critical for SOC 2 CC7.1 (the auditor will ask whether exceptions were documented) and SOX (risk acceptance must be formally recorded).

**Emergency change process:**

SOX auditors specifically test for emergency change procedures. The architecture defines an `EmergencyBuildWorkflow` for situations where a critical production issue requires deploying a patched AMI faster than the standard pipeline allows (e.g., the CIS benchmark runner is down, or a zero-day requires immediate response):

```mermaid
flowchart LR
    Emergency["🚨 Emergency<br/>triggered"]
    Emergency --> Auth["Security lead<br/>approval required"]
    Auth --> Build2["Standard build<br/>(Packer + SBOM)"]
    Build2 --> ReducedScan["Reduced scan:<br/>vuln scan + secrets<br/>(no CIS benchmark)"]
    ReducedScan --> Gate2{"Reduced<br/>quality gate"}
    Gate2 -->|Pass| SignDeploy["Sign + Deploy<br/>(tagged as emergency)"]
    Gate2 -->|Fail| Block2["❌ Blocked<br/>(even in emergency)"]
    SignDeploy --> Retro["Retrospective full scan<br/>scheduled within 48 hours"]
    Retro --> Link["Results linked back<br/>to emergency build record"]

    style Emergency fill:#C0392B,color:#fff
    style Block2 fill:#C0392B,color:#fff
```

Key constraints on emergency builds:

- Emergency builds still require vulnerability scanning and secrets detection — only the CIS benchmark is skipped.
- The emergency workflow records the justification, the approver (who must be a security lead, not the builder), and the reduced scan scope.
- A retrospective full scan is automatically scheduled via Temporal's `workflow.Sleep` for 48 hours after the emergency deploy. If the retrospective scan fails, the AMI is flagged for immediate replacement.
- An `ami.emergency` Kafka event is emitted, ensuring the security team has visibility and the event appears on the compliance dashboard.
- Emergency builds are tracked as a compliance KPI — high frequency indicates a process problem.

**For compliance engineers:** This stage produces evidence for SOC 2 CC6.8 (prevention of unauthorised software), CC7.1 (vulnerability monitoring), ISO 27001 A.8.8 (technical vulnerability management), and Cyber Essentials security update management. The immutable storage of scan results (SOX, SOC 2 CC8.1) means these records cannot be retroactively altered.

---

### 5.3 Register

```mermaid
flowchart TD
    ScanPass["Scan Passed + Signed"]
    ScanPass --> WriteInitial["Write initial metadata<br/>(status: AWAITING_APPROVAL)"]
    WriteInitial --> Approval["AwaitApproval Activity<br/>(blocks until approval received)"]

    subgraph ApprovalMechanism["Approval Mechanism"]
        direction TB
        Notify["Notify eligible approvers<br/>(Slack / email / Strata UI)"]
        Notify --> Review["Approver reviews<br/>scan results + SBOM"]
        Review --> Submit["Approver submits decision<br/>via Strata API (OIDC-authenticated)"]
        Submit --> SoD{"Segregation of<br/>Duties Check"}
        SoD -->|"approver ≠ builder"| Valid["✅ Approval valid"]
        SoD -->|"approver = builder"| Reject2["❌ Rejected:<br/>cannot self-approve"]
    end

    Approval --> ApprovalMechanism
    Valid --> Write["Write approval metadata<br/>(status: APPROVED)"]
    Write --> Stream["Publish to Kafka<br/>(ami.approved event)"]
    Write --> Parquet["Write to S3 Parquet<br/>(datalake append)"]

    Write --> PG["PostgreSQL"]
    Stream --> KafkaTopic["Kafka Topics"]
    Parquet --> S3["S3 Datalake"]

    KafkaTopic --> Consumers["Downstream Consumers"]

    subgraph Consumers
        direction TB
        Alert["Alerting<br/>(new AMI available)"]
        Dash["Dashboard<br/>(fleet state update)"]
        Reconcile["Reconciliation<br/>(spoke fleet check)"]
    end

    PG --> Trino["Trino<br/>(federated queries)"]
    S3 --> Trino

    style ScanPass fill:#27AE60,color:#fff
    style Trino fill:#2E75B6,color:#fff
    style Reject2 fill:#C0392B,color:#fff
```

The register stage is the **backbone of auditability**. It records the complete metadata footprint of the image, enforces the human approval gate with segregation of duties, and makes the full lifecycle queryable.

**Formal approval mechanism:**

SOX segregation of duties requires provable separation between the person who makes a change and the person who approves it. The architecture enforces this through the `AwaitApproval` activity in the `RegisterWorkflow`:

1. After the scan stage passes and the image is signed, the `RegisterWorkflow` writes initial metadata with status `AWAITING_APPROVAL` and invokes the `AwaitApproval` activity.
2. The activity sends a notification (Slack, email, or Strata dashboard) to eligible approvers — defined as members of the `ami-approvers` group who are **not** the identity that initiated the build.
3. The approver reviews the scan results, SBOM summary, and CIS score via the Strata API or dashboard, then submits their approval decision.
4. The approval is submitted via the Strata API, which authenticates the approver via OIDC/SSO. The API enforces the segregation of duties check: if `approver_identity == builder_identity`, the approval is rejected with an error. This is a hard architectural constraint, not a policy that can be bypassed.
5. Upon valid approval, the workflow writes the approval metadata (approver identity, timestamp, decision) and transitions the AMI to `APPROVED` status.

The `AwaitApproval` activity uses Temporal's signal mechanism, allowing the workflow to block indefinitely until an approval signal is received. If no approval is received within a configurable timeout (default: 48 hours), the AMI is automatically transitioned to `EXPIRED` and must be rebuilt.

**What gets registered:**

Every AMI gets a metadata record containing:

```
ami_id:            ami-0abc123def456
build_id:          build-2026-03-01-001
git_commit:        a1b2c3d4e5f6
packer_template:   templates/eks-node/v2.4.1
base_ami:          ami-0golden789
builder_identity:  ci-service-account@build-pipeline
build_timestamp:   2026-03-01T14:22:00Z
sbom_location:     s3://strata-artefacts/sboms/ami-0abc123def456.cdx.json
scan_results:      s3://strata-artefacts/scans/ami-0abc123def456.json
signature:         s3://strata-artefacts/sigs/ami-0abc123def456.sig
cis_score:         97.2
critical_cves:     0
high_cves:         1
quality_gate:      PASS
status:            APPROVED
approved_by:       jane.smith@company.com
approved_at:       2026-03-01T15:00:00Z
approval_method:   strata-api (OIDC: jane.smith@company.com)
deployed_to:       [prod-us-east-1, staging-eu-west-1]
retire_by:         2026-09-01T00:00:00Z
```

**Append-only semantics:** The metadata store never updates existing records. When an AMI's status changes (e.g., from `APPROVED` to `DEPRECATED`), a new event is appended with the new status, the timestamp, and the actor who initiated the change. The full history of every AMI is preserved and queryable.

**Kafka event types:**

| Event | Trigger | Consumers |
|---|---|---|
| `ami.built` | Build stage completes | Dashboard, audit log |
| `ami.scanned` | Scan stage completes | Dashboard, quality gate evaluator |
| `ami.signed` | Image signed after quality gate pass | Signature store, audit log |
| `ami.approved` | Quality gate passes + human approval | Spoke account notifiers, deployment pipeline |
| `ami.deployed` | AMI launched in a spoke account | Fleet state tracker, compliance dashboard |
| `ami.deprecated` | EOL date reached or new CVE discovered | Spoke account alerting, Karpenter constraint updater |
| `ami.retired` | All instances on this AMI terminated | Archive processor, retention manager |
| `ami.emergency` | Emergency build initiated outside standard process | Security team alerting, retrospective scan scheduler |
| `fleet.drift` | Running instance doesn't match approved AMI | Alerting, incident response |
| `cve.correlated` | New CVE matched against active SBOM | AMI deprecation workflow, team notification |
| `access.reviewed` | Quarterly access review completed | Audit log, compliance dashboard |
| `integrity.alert` | Datalake hash chain or signature verification failure | Security team, incident response |

**For compliance engineers:** The register stage is where the system satisfies ISO 27001 A.5.9 (asset inventory), SOX audit trail requirements, and SOC 2 CC8.1 (document phase of the change lifecycle). The append-only design is specifically chosen for SOX tamper-evidence — auditors can verify that no records were modified after the fact.

---

### 5.4 Deploy

```mermaid
flowchart LR
    Approved["AMI status: APPROVED"]
    Approved --> Verify["Verify signature<br/>(cosign verify)"]
    Verify -->|"Valid"| Share["Share AMI to<br/>spoke accounts<br/>(cross-account)"]
    Verify -->|"Invalid"| Block["❌ Deployment blocked<br/>integrity alert raised"]
    
    Share --> Update["Update Karpenter<br/>AMI constraints"]
    Share --> ASGUpdate["Update ASG<br/>launch templates"]
    
    subgraph Spoke["Spoke Account"]
        Karpenter["Karpenter provisions<br/>new nodes with<br/>approved AMI"]
        ASG["ASG launches<br/>instances with<br/>approved AMI"]
    end

    Update --> Karpenter
    ASGUpdate --> ASG

    subgraph Reconciliation["Continuous Reconciliation"]
        Check["Compare running instances<br/>against registry"]
        Check -->|"All match"| OK["✅ Compliant"]
        Check -->|"Mismatch found"| Alert["⚠️ Drift Alert<br/>→ Kafka event"]
    end

    Karpenter & ASG -.-> Check

    style OK fill:#27AE60,color:#fff
    style Alert fill:#E67E22,color:#fff
    style Block fill:#C0392B,color:#fff
```

Deployment is where the approved AMI reaches running infrastructure. The key architectural decisions are that **the pipeline controls what Karpenter and ASGs are allowed to use**, and that **every image is signature-verified before deployment**.

**Signature verification at deploy time:**

Before an AMI is shared to spoke accounts, the `DeployWorkflow` runs a `VerifySignature` activity that validates the image's cosign signature against the pipeline's signing key. If the signature is missing or invalid — indicating the image may have been tampered with after scanning — deployment is blocked and an integrity alert is raised. This ensures that the image reaching production is cryptographically proven to be the one that passed the quality gate.

**How Karpenter is constrained:**

Karpenter's `EC2NodeClass` has an `amiSelectorTerms` field. The pipeline updates this to reference only AMIs that are `APPROVED` in the Strata registry. When a new AMI is approved, the pipeline patches the `EC2NodeClass` to include it. When an AMI is deprecated, it is removed. Karpenter can only provision nodes from the approved set.

**Fleet state telemetry:**

A lightweight agent (or CloudWatch Events integration) in each spoke account publishes instance lifecycle events to the central Kafka cluster. These events record which AMI each instance booted from, when it launched, and when it terminated. This gives the datalake continuous visibility into what is actually running in every spoke account.

**Continuous reconciliation:**

A reconciliation loop runs every N minutes (configurable, default 5), comparing the set of running instances (from fleet telemetry) against the registry of approved AMIs. Any instance running an AMI that is not `APPROVED` (or that has been `DEPRECATED` since launch) generates a `fleet.drift` event. This event triggers alerts and, depending on policy, can initiate automated rolling replacement.

**For compliance engineers:** This stage satisfies SOX segregation of duties (different identities build vs. deploy), SOC 2 CC7.2 (anomaly detection via drift alerts), ISO 27001 A.8.31 (environment separation), and Cyber Essentials requirements for knowing what is running on the estate.

---

### 5.5 Retire

```mermaid
stateDiagram-v2
    [*] --> BUILDING : Build initiated
    BUILDING --> SCANNING : Build complete
    SCANNING --> APPROVED : Quality gate passed
    SCANNING --> REJECTED : Quality gate failed
    APPROVED --> DEPLOYED : First instance launched
    DEPLOYED --> DEPRECATED : EOL reached / new critical CVE / superseded
    DEPRECATED --> RETIRED : All instances terminated
    REJECTED --> [*] : Artefacts retained for audit
    RETIRED --> [*] : Artefacts retained per retention policy (7yr)
```

Every AMI has a finite lifecycle. The retire stage governs end-of-life transitions.

**Deprecation triggers:**
- **Scheduled EOL:** Each AMI is assigned a `retire_by` date at build time (default: 90 days). The retirement workflow sends notifications at 30, 14, and 7 days before EOL.
- **New critical CVE:** When a new CVE is published that affects packages in a deployed AMI (detected by correlating the CVE feed with stored SBOMs), the AMI is automatically flagged for deprecation. If the CVE is critical (CVSS ≥ 9.0), the deprecation is immediate.
- **Superseded:** When a new AMI version passes the quality gate and is approved, previous versions of the same image family begin their deprecation countdown.

**Enforcement:**
- Deprecated AMIs are removed from Karpenter's `amiSelectorTerms` and ASG launch templates, preventing new launches.
- Running instances on deprecated AMIs are flagged in the compliance dashboard. Depending on policy, automated rolling replacement may be triggered.
- After a grace period (configurable, default 7 days), the reconciliation loop treats instances on deprecated AMIs as drift events.

**Artefact retention:**
- AMI artefacts (SBOMs, scan results, build logs, metadata records) are **never deleted** during the retention period. Even after an AMI is retired and deregistered from AWS, its compliance record remains in the datalake.
- The retention policy is set to **7 years** to satisfy the most demanding framework requirement (SOX Section 802).

**For compliance engineers:** This stage satisfies Cyber Essentials security update management (EOL software must be removed), SOC 2 CC7.1 (vulnerability remediation tracking), ISO 27001 A.8.8 (taking appropriate measures when vulnerabilities are identified), and SOX requirements for record retention.

---

## 6. Datalake Architecture

The datalake is the **most important component for compliance**. Without it, the pipeline produces AMIs but cannot prove compliance historically. With it, every question in the [compliance question bank](compliance-question-bank.md) is answerable.

```mermaid
flowchart TB
    subgraph Sources["Event Sources"]
        S1["Pipeline Events<br/>(builds, scans, approvals)"]
        S2["Fleet State Events<br/>(instance launches, terminations)"]
        S3["External Feeds<br/>(CVE databases, EOL notices)"]
    end

    subgraph Kafka["Kafka — Event Bus"]
        T1["ami.lifecycle"]
        T2["fleet.state"]
        T3["cve.feed"]
        T4["fleet.drift"]
    end

    subgraph Hot["Hot Tier — PostgreSQL"]
        H1["Current AMI metadata"]
        H2["Active fleet state"]
        H3["Recent events (18 months)"]
    end

    subgraph Lake["Warm Tier — S3 Parquet"]
        L1["Partitioned by year/month/day"]
        L2["Full event history"]
        L3["SBOM archive"]
        L4["Scan result archive"]
    end

    subgraph Cold["Cold Tier — S3 Glacier"]
        C1["Events older than 3 years"]
        C2["Restorable within 12 hours"]
    end

    subgraph Query["Query Layer"]
        Trino["Trino<br/>(federated across PG + S3)"]
        API["Strata API<br/>(programmatic access)"]
        Dashboard["Compliance Dashboard<br/>(Grafana / custom)"]
    end

    Sources --> Kafka
    Kafka --> Hot
    Kafka --> Lake
    Hot -->|"Age-off after 18 months"| Lake
    Lake -->|"Age-off after 3 years"| Cold

    Hot --> Trino
    Lake --> Trino
    Cold -.->|"Restore on demand"| Trino
    Trino --> API --> Dashboard

    style Kafka fill:#1B2A4A,color:#fff
    style Trino fill:#2E75B6,color:#fff
```

### Storage Tiers

| Tier | Technology | Retention | Query Latency | Use Case |
|---|---|---|---|---|
| **Hot** | PostgreSQL | 18 months | < 1 second | Operational queries: current fleet state, recent AMI lookups, dashboard driving |
| **Warm** | S3 Parquet | 18 months – 3 years | 5–30 seconds (Trino) | Historical compliance queries: "What was running on [date]?", audit evidence |
| **Cold** | S3 Glacier | 3 – 7 years | 12 hours (restore) | SOX retention: deep historical records, rarely accessed but must be available |

### Integrity Verification

Claiming the datalake is "append-only" is a policy statement. Auditors want a control. The architecture enforces immutability through three independent mechanisms:

```mermaid
flowchart TD
    subgraph Layer1["Layer 1 — Storage Enforcement"]
        OL["S3 Object Lock<br/>(Compliance mode)<br/>WORM protection"]
        PGA["pgaudit extension<br/>Logs all DML on<br/>metadata tables"]
    end

    subgraph Layer2["Layer 2 — Cryptographic Verification"]
        HC["Hash Chain<br/>Each event includes SHA-256<br/>of previous event"]
        CP["Periodic Checkpoints<br/>Chain digest stored in<br/>separate AWS account"]
    end

    subgraph Layer3["Layer 3 — Independent Audit"]
        IV["IntegrityVerificationWorkflow<br/>(Temporal, daily)<br/>Walks chain, reports breaks"]
    end

    Layer1 --> Layer2 --> Layer3

    IV -->|"Chain intact"| OK["✅ Integrity confirmed"]
    IV -->|"Break detected"| Alert2["🚨 integrity.alert event"]

    style Alert2 fill:#C0392B,color:#fff
```

**S3 Object Lock (Compliance mode):** The Parquet and artefacts S3 buckets are configured with Object Lock in Compliance mode. This provides WORM (Write Once Read Many) protection enforced by AWS at the storage layer — even an AWS root account cannot delete or overwrite objects during the retention period. This is the strongest available guarantee that historical records cannot be tampered with.

**Cryptographic hash chain:** Each event record written to the datalake includes a `prev_event_hash` field containing the SHA-256 hash of the previous event. This creates a linked chain where any modification to a historical record breaks all subsequent hashes and is immediately detectable. Periodic chain checkpoints (a digest of the chain state) are written to a separate AWS account that pipeline operators do not have access to, providing independent verification.

**pgaudit:** The PostgreSQL metadata store has the pgaudit extension enabled, logging all INSERT, UPDATE, and DELETE operations on metadata tables. Even if someone bypasses the application layer and runs raw SQL against the database, the operation is captured. UPDATE and DELETE operations on audit tables trigger an immediate `integrity.alert` Kafka event.

**IntegrityVerificationWorkflow:** A daily Temporal workflow walks the hash chain from the last verified checkpoint, confirms continuity, and records the verification result. If a break is detected, it raises an `integrity.alert` event and notifies the security team. The verification result is itself stored as an immutable record (in the separate checkpoint account), creating a verifiable history of integrity checks.

### Partitioning Strategy

Parquet files on S3 are partitioned by `year/month/day/event_type`:

```
s3://strata-datalake/
  events/
    year=2026/
      month=03/
        day=01/
          event_type=ami.built/
            part-00000.parquet
          event_type=ami.scanned/
            part-00000.parquet
          event_type=fleet.state/
            part-00000.parquet
  sboms/
    ami-0abc123def456.cdx.json
    ami-0def456abc789.cdx.json
  scans/
    ami-0abc123def456.json
    ami-0def456abc789.json
```

This partitioning scheme allows Trino to prune partitions aggressively when querying specific date ranges, keeping query performance manageable even over years of accumulated data.

---

## 7. Orchestration — Temporal

We chose **Temporal** over alternatives (Argo Workflows, Step Functions, GitHub Actions) for specific reasons that matter for both reliability and compliance.

```mermaid
flowchart TD
    subgraph Root["Root Workflow — AMILifecycleWorkflow"]
        Start["Start<br/>(trigger received)"]
        Start --> BuildChild["Child Workflow<br/>BuildWorkflow"]
        BuildChild --> ScanChild["Child Workflow<br/>ScanWorkflow<br/>(includes signing)"]
        ScanChild --> Decision{"Quality Gate<br/>Decision"}
        Decision -->|Pass| RegisterChild["Child Workflow<br/>RegisterWorkflow<br/>(includes AwaitApproval)"]
        Decision -->|Fail| HandleReject["Record Rejection<br/>+ Notify"]
        RegisterChild --> DeployChild["Child Workflow<br/>DeployWorkflow<br/>(includes VerifySignature)"]
        DeployChild --> ScheduleRetire["Schedule<br/>RetireWorkflow<br/>(delayed start)"]
    end

    subgraph Activities["Activities (executed by workers)"]
        A1["LaunchBuilder"]
        A2["RunPacker"]
        A3["GenerateSBOM"]
        A4["RunGrype"]
        A5["RunCISBenchmark"]
        A11["RunSecretsDetection"]
        A6["EvaluateQualityGate"]
        A12["SignImage"]
        A7["WriteMetadata"]
        A13["AwaitApproval (signal-based)"]
        A8["PublishKafkaEvent"]
        A14["VerifySignature"]
        A9["ShareAMICrossAccount"]
        A10["UpdateKarpenterConstraint"]
    end

    BuildChild -.-> A1 & A2 & A3
    ScanChild -.-> A4 & A5 & A11 & A6 & A12
    RegisterChild -.-> A7 & A13 & A8
    DeployChild -.-> A14 & A9 & A10
```

**Why Temporal?**

| Requirement | How Temporal Delivers |
|---|---|
| **Durability** | If a worker crashes mid-scan, Temporal replays the workflow from the last completed activity. No manual re-runs, no lost state. |
| **Exactly-once semantics** | Activities are retried with idempotency keys. An AMI is never scanned twice, never registered twice, never deployed twice for the same workflow execution. |
| **Full audit trail** | Every workflow execution is recorded in Temporal's event history. The Temporal Web UI provides a visual replay of every decision the pipeline made, which is powerful evidence for auditors. |
| **Concurrency control** | We use Temporal semaphores to limit concurrent builds (default: 3 workers). This prevents resource exhaustion and keeps costs predictable. |
| **Long-running workflows** | The retire stage uses Temporal's `workflow.Sleep` to schedule deprecation notifications 90 days in the future. No cron jobs, no external schedulers. |
| **Observability** | Temporal provides execution metrics, latency histograms, and failure rates out of the box. These feed into our pipeline health dashboard. |

**Worker topology:**

Workers are deployed as a Go binary with a pool of activity workers. Each worker type is specialised:

| Worker Type | Activities | Concurrency | Notes |
|---|---|---|---|
| `build-worker` | LaunchBuilder, RunPacker, GenerateSBOM | 3 (semaphore-limited) | Runs in the build account with IAM role for EC2 |
| `scan-worker` | RunGrype, RunCISBenchmark, EvaluateQualityGate | 5 | Stateless, can scale horizontally |
| `register-worker` | WriteMetadata, PublishKafkaEvent | 3 | Needs write access to PostgreSQL and Kafka |
| `deploy-worker` | ShareAMICrossAccount, VerifySignature, UpdateKarpenterConstraint | 2 | Needs cross-account assume-role permissions |
| `governance-worker` | RunAccessReview, RunCVEWatch, RunReconciliation | 1 | Scheduled workflows for continuous compliance |

**Scheduled governance workflows:**

In addition to the on-demand AMI lifecycle workflows, Temporal runs several scheduled workflows that maintain continuous compliance:

| Workflow | Schedule | Purpose |
|---|---|---|
| `AccessReviewWorkflow` | Quarterly | Queries current IAM role assignments, Vault policies, and PostgreSQL RBAC grants. Compares against an expected baseline stored in Git. Produces a diff report requiring human sign-off. Records the review event (reviewer, findings, remediation actions) in the datalake. |
| `CVEWatchWorkflow` | Every 6 hours | Pulls latest vulnerability data from NVD/OSV feeds, correlates against all active SBOMs, writes matches to `CVE_CORRELATION`, triggers deprecation for affected AMIs with critical/high CVEs. |
| `FleetReconciliationWorkflow` | Every 5 minutes | Compares running instances across all spoke accounts against the registry of approved AMIs. Raises `fleet.drift` events for any mismatches. |

---

## 8. Data Model

The core data model is intentionally simple. Complexity lives in the query layer, not the storage layer.

```mermaid
erDiagram
    BASE_IMAGE_INVENTORY {
        string base_ami_id PK
        string os_name
        string os_version
        string supplier
        string source_url
        date support_eol_date
        date extended_support_eol_date
        string sbom_s3_path
        timestamp last_checked_at
        string status
    }

    AMI_BUILD {
        string ami_id PK
        string build_id UK
        string git_commit
        string packer_template_version
        string base_ami_id FK
        string builder_identity
        timestamp build_started_at
        timestamp build_completed_at
        string sbom_s3_path
        string build_log_s3_path
        string attestation_s3_path
    }

    AMI_SCAN {
        string scan_id PK
        string ami_id FK
        string scanner_version
        int critical_cves
        int high_cves
        int medium_cves
        int secrets_findings
        float cis_score
        string scan_results_s3_path
        string signature_s3_path
        string quality_gate_result
        string override_approver
        string override_justification
        timestamp scanned_at
    }

    AMI_APPROVAL {
        string approval_id PK
        string ami_id FK
        string approver_identity
        string approval_method
        string decision
        string builder_identity
        timestamp requested_at
        timestamp decided_at
    }

    AMI_LIFECYCLE {
        string event_id PK
        string ami_id FK
        string status
        string actor_identity
        string reason
        timestamp occurred_at
    }

    FLEET_STATE {
        string event_id PK
        string instance_id
        string ami_id FK
        string account_id
        string region
        string event_type
        timestamp occurred_at
    }

    CVE_CORRELATION {
        string correlation_id PK
        string cve_id
        string ami_id FK
        string affected_package
        string fix_version
        timestamp cve_published_at
        timestamp detected_at
        timestamp remediated_at
    }

    BASE_IMAGE_INVENTORY ||--o{ AMI_BUILD : "derived from"
    AMI_BUILD ||--o{ AMI_SCAN : "scanned"
    AMI_BUILD ||--o{ AMI_APPROVAL : "approved"
    AMI_BUILD ||--o{ AMI_LIFECYCLE : "lifecycle events"
    AMI_BUILD ||--o{ FLEET_STATE : "deployed instances"
    AMI_BUILD ||--o{ CVE_CORRELATION : "affected by CVEs"
    BASE_IMAGE_INVENTORY ||--o{ CVE_CORRELATION : "affected by CVEs"
```

**Key design decisions:**

- **`BASE_IMAGE_INVENTORY` tracks third-party dependencies.** ISO 27001 A.5.19–A.5.22 requires governance of supplier relationships. Every golden/base image used by the pipeline is a third-party dependency (from AWS, Canonical, Red Hat, etc.). This table tracks the supplier, support lifecycle dates, and vulnerability state of each base image. The `CVEWatchWorkflow` correlates new CVEs against base image SBOMs as well as derived AMI SBOMs. When a base image approaches end-of-life, the pipeline generates a migration advisory for all AMIs derived from it.
- **`AMI_APPROVAL` is the segregation of duties audit trail.** Every approval decision is recorded separately from the lifecycle event, capturing both the approver and builder identities. This allows auditors to query: "Show me every approval where the approver was from the same team as the builder" or "What is the average approval latency?"
- **`AMI_LIFECYCLE` is the general audit trail.** Every status change (BUILDING → SCANNING → AWAITING_APPROVAL → APPROVED → DEPLOYED → DEPRECATED → RETIRED) produces a row. The table is append-only. To find the current status of an AMI, query the most recent event for that `ami_id`.
- **`FLEET_STATE` is the fleet telemetry table.** Every instance launch and termination in every spoke account produces a row. This enables point-in-time fleet reconstruction: "What instances were running at timestamp T?" = all instances where `launch_time <= T AND (termination_time IS NULL OR termination_time > T)`.
- **`CVE_CORRELATION` bridges vulnerabilities and images.** When a new CVE is published, the `CVEWatchWorkflow` (running every 6 hours) correlates it against all active SBOMs — both derived AMIs and base images — and populates this table. This enables the query: "Given this CVE, which running instances are affected?" as well as "For this AMI, what was the MTTR for each CVE?"

**Continuous CVE monitoring flow:**

The scan stage catches vulnerabilities known at build time. But the Cyber Essentials 14-day patching clock starts when a CVE is published, not when we build. The `CVEWatchWorkflow` closes this gap:

```mermaid
flowchart TD
    Feed["CVE Feed<br/>(NVD / OSV)"]
    Feed -->|"Every 6 hours"| Watch["CVEWatchWorkflow<br/>(Temporal)"]
    Watch --> Fetch["Fetch new CVEs<br/>since last run"]
    Fetch --> Correlate["Correlate against all<br/>SBOMs where AMI status<br/>= APPROVED or DEPLOYED"]
    Correlate -->|"Match found"| Write["Write to<br/>CVE_CORRELATION<br/>(detected_at = now)"]
    Write --> Assess{"Severity?"}
    Assess -->|"Critical (CVSS ≥ 9.0)"| AutoDep["Auto-deprecate<br/>affected AMIs<br/>+ immediate alert"]
    Assess -->|"High (CVSS 7.0–8.9)"| Alert3["Alert owning teams<br/>+ start 14-day clock"]
    Assess -->|"Medium / Low"| Flag["Flag for<br/>next build cycle"]

    style Feed fill:#1B2A4A,color:#fff
    style AutoDep fill:#C0392B,color:#fff
```

The `detected_at` timestamp in `CVE_CORRELATION` is critical for compliance — it proves when the organisation became aware of the vulnerability, establishing the start of the remediation window. The `remediated_at` timestamp is populated when a patched AMI is deployed fleet-wide, proving the window was closed within the required timeframe.

---

## 9. Query Patterns

These are the queries that power compliance reporting and incident response. They demonstrate why the datalake exists.

### Point-in-Time Fleet Snapshot

_"What was running in production on 2025-02-15, and what vulnerabilities did it have?"_

```sql
-- Reconstruct fleet state at a point in time
WITH fleet_at_date AS (
  SELECT DISTINCT instance_id, ami_id, account_id, region
  FROM fleet_state
  WHERE event_type = 'LAUNCH'
    AND occurred_at <= TIMESTAMP '2025-02-15 23:59:59'
    AND instance_id NOT IN (
      SELECT instance_id FROM fleet_state
      WHERE event_type = 'TERMINATE'
        AND occurred_at <= TIMESTAMP '2025-02-15 23:59:59'
    )
    AND account_id IN ('111111111111', '222222222222')  -- prod accounts
)
SELECT
  f.instance_id,
  f.ami_id,
  f.account_id,
  s.critical_cves,
  s.high_cves,
  s.cis_score
FROM fleet_at_date f
JOIN ami_scan s ON f.ami_id = s.ami_id
```

### CVE Impact Assessment

_"CVE-2025-12345 was just published. What's the blast radius?"_

```sql
SELECT
  f.instance_id,
  f.account_id,
  f.region,
  b.ami_id,
  c.affected_package,
  c.fix_version
FROM cve_correlation c
JOIN ami_build b ON c.ami_id = b.ami_id
JOIN fleet_state f ON b.ami_id = f.ami_id
  AND f.event_type = 'LAUNCH'
  AND f.instance_id NOT IN (
    SELECT instance_id FROM fleet_state WHERE event_type = 'TERMINATE'
  )
WHERE c.cve_id = 'CVE-2025-12345'
```

### Remediation Velocity (MTTR)

_"What is our average time from CVE publication to fleet-wide remediation?"_

```sql
SELECT
  AVG(DATE_DIFF('hour', cve_published_at, remediated_at)) AS avg_mttr_hours,
  PERCENTILE_CONT(0.95) WITHIN GROUP (
    ORDER BY DATE_DIFF('hour', cve_published_at, remediated_at)
  ) AS p95_mttr_hours
FROM cve_correlation
WHERE remediated_at IS NOT NULL
  AND cve_published_at >= CURRENT_DATE - INTERVAL '90' DAY
```

### Fleet Freshness

_"What percentage of our fleet is running an AMI built within the last 30 days?"_

```sql
WITH running AS (
  SELECT f.instance_id, b.build_completed_at
  FROM fleet_state f
  JOIN ami_build b ON f.ami_id = b.ami_id
  WHERE f.event_type = 'LAUNCH'
    AND f.instance_id NOT IN (
      SELECT instance_id FROM fleet_state WHERE event_type = 'TERMINATE'
    )
)
SELECT
  COUNT(*) AS total_instances,
  COUNT(*) FILTER (
    WHERE build_completed_at >= CURRENT_DATE - INTERVAL '30' DAY
  ) AS fresh_instances,
  ROUND(
    100.0 * COUNT(*) FILTER (
      WHERE build_completed_at >= CURRENT_DATE - INTERVAL '30' DAY
    ) / COUNT(*), 1
  ) AS freshness_pct
FROM running
```

---

## 10. Security Architecture

```mermaid
flowchart TD
    subgraph Vault["HashiCorp Vault"]
        V1["Build-time secrets<br/>(AWS creds, API keys)"]
        V2["Pipeline credentials<br/>(DB, Kafka, S3)"]
        V3["Cross-account<br/>assume-role configs"]
        V4["Image signing keys<br/>(cosign private key)"]
    end

    subgraph IAM["IAM Boundaries"]
        I1["Build role:<br/>ec2:RunInstances,<br/>ec2:CreateImage"]
        I2["Scan role:<br/>s3:GetObject (SBOMs),<br/>s3:PutObject (results)"]
        I3["Register role:<br/>rds:Write, kafka:Produce"]
        I4["Deploy role:<br/>ec2:ModifyImageAttribute,<br/>eks:PatchNodeClass"]
        I5["Audit role:<br/>READ-ONLY on all tables"]
    end

    subgraph Principles["Security Principles"]
        P1["Least privilege per stage"]
        P2["No persistent credentials"]
        P3["Auto-rotation via Vault"]
        P4["Separate IAM roles per worker type"]
        P5["Auditor access = read-only, time-bounded"]
        P6["Signing key accessible only to scan workers"]
    end

    Vault --> IAM
    IAM --> Principles
```

**Key security properties:**

- **Least privilege per stage:** Each Temporal worker type assumes a different IAM role scoped to only the AWS APIs it needs. The build worker can create images but cannot deploy them. The deploy worker can share images but cannot create them.
- **No long-lived credentials:** All credentials are short-lived, retrieved from Vault at activity execution time, and expire after use. Nothing is stored on disk or in environment variables.
- **Image signing key isolation:** The cosign private key is stored in Vault and accessible only to the scan worker role. Build workers cannot sign, deploy workers can only verify (using the public key). This means a compromised build worker cannot produce a signed image that bypasses the scan stage.
- **Datalake RBAC:** The PostgreSQL metadata store and Trino query layer enforce role-based access. Pipeline operators can write but cannot delete. Auditors can read but cannot write. Engineers can query fleet state for their own accounts but not others.
- **Encryption:** Data at rest (S3, PostgreSQL, Kafka) is encrypted with KMS keys managed per-account. Data in transit uses TLS everywhere. SBOMs and scan results are integrity-checked via SHA-256 checksums stored in the metadata record.

---

## 11. Multi-Cloud Strategy

The architecture is designed for AWS today but extensible to multi-cloud. The open-source tooling choices are deliberate.

```mermaid
flowchart TD
    subgraph Control["Strata Control Plane<br/>(cloud-agnostic)"]
        Temporal2["Temporal"]
        PG2["PostgreSQL"]
        Kafka2["Kafka"]
        Trino2["Trino"]
        Vault2["Vault"]
    end

    subgraph AWS["AWS"]
        AWSH["Hub Account"]
        AWSS["Spoke Accounts"]
        AWSH -->|Packer + AMI| AWSS
    end

    subgraph GCP["GCP (future)"]
        GCPH["Hub Project"]
        GCPS["Spoke Projects"]
        GCPH -->|Packer + GCE Image| GCPS
    end

    subgraph Azure["Azure (future)"]
        AZH["Hub Subscription"]
        AZS["Spoke Subscriptions"]
        AZH -->|Packer + Managed Image| AZS
    end

    Control --> AWS
    Control -.-> GCP
    Control -.-> Azure

    style GCP stroke-dasharray: 5 5
    style Azure stroke-dasharray: 5 5
```

**What changes per cloud:**
- The Packer builder type (amazon-ebs → googlecompute → azure-arm)
- The image sharing mechanism (AMI sharing → Image Family → Shared Image Gallery)
- The fleet telemetry source (CloudWatch Events → Cloud Asset Inventory → Azure Resource Graph)

**What stays the same across all clouds:**
- Temporal workflows, worker logic, and activity interfaces
- PostgreSQL metadata schema and Kafka event topics
- Trino queries and compliance dashboards
- SBOM format (CycloneDX), scanner (Grype), and quality gate logic
- The entire compliance evidence chain

This is why we chose Packer (multi-cloud builder), Temporal (cloud-agnostic orchestrator), and PostgreSQL/Kafka/Trino (cloud-agnostic data stack) over AWS-native equivalents.

---

## 12. Observability

```mermaid
flowchart LR
    subgraph Metrics["Pipeline Metrics"]
        M1["Build duration (p50/p95/p99)"]
        M2["Scan duration"]
        M3["Quality gate pass rate"]
        M4["MTTR per CVE severity"]
        M5["Fleet freshness %"]
        M6["Version sprawl count"]
        M7["Drift event rate"]
    end

    subgraph Health["System Health"]
        H1["Temporal workflow failure rate"]
        H2["Kafka consumer lag"]
        H3["PostgreSQL replication lag"]
        H4["Trino query latency"]
    end

    subgraph Compliance["Compliance KPIs"]
        C1["% of fleet on approved AMIs"]
        C2["Days since last critical CVE unpatched"]
        C3["Avg time to full fleet deployment"]
        C4["Quality gate override frequency"]
        C5["Emergency build frequency"]
        C6["Approval latency (time in AWAITING_APPROVAL)"]
        C7["Datalake integrity check status"]
        C8["Base image EOL countdown"]
        C9["Access review completion rate"]
    end

    Metrics & Health & Compliance --> Grafana["Grafana Dashboard"]
    Compliance --> Board["Board-Ready Report<br/>(auto-generated)"]
```

**Pipeline SLOs:**

| Metric | Target | Rationale |
|---|---|---|
| Build + Scan + Register duration | < 30 minutes | Enables sub-14-day patch response (Cyber Essentials) with margin |
| Fleet-wide deployment after approval | < 4 hours | Critical CVE remediation velocity |
| Drift detection latency | < 10 minutes | Near-real-time anomaly detection (SOC 2 CC7.2) |
| Point-in-time query response | < 60 seconds | Auditor asks "what was running on [date]?" — answer fast |
| Dashboard data freshness | < 5 minutes | Operational decision-making requires current data |

---

## 13. Compliance Traceability

This diagram shows how a single running instance traces back through every pipeline stage to its origin, satisfying the end-to-end provenance requirement (question 50 in the compliance question bank).

```mermaid
flowchart RL
    Instance["Running EC2 Instance<br/>i-0abc123"]
    Instance -->|"booted from"| AMI["AMI<br/>ami-0def456"]
    AMI -->|"signature verified"| Sig["Cosign Signature<br/>signed by: scan-worker<br/>verified at deploy time"]
    AMI -->|"approved by"| Approval["Approval Record<br/>approver: jane.smith<br/>builder: ci-svc<br/>(SoD enforced)"]
    AMI -->|"scanned at"| ScanResult["Scan Result<br/>0 critical, 1 high, 0 secrets<br/>CIS: 97.2%"]
    AMI -->|"built from"| BuildLog["Build Record<br/>builder: ci-svc<br/>duration: 8m 22s"]
    BuildLog -->|"used template"| Template["Packer Template<br/>v2.4.1<br/>git: a1b2c3d"]
    BuildLog -->|"based on"| BaseAMI["Base AMI<br/>ami-0golden<br/>(Amazon Linux 2023)"]
    BaseAMI -->|"tracked in"| Supplier["Base Image Inventory<br/>supplier: AWS<br/>EOL: 2028-03-01"]
    AMI -->|"contains"| SBOM["SBOM<br/>1,247 packages<br/>CycloneDX format"]
    SBOM -->|"correlated with"| CVEs["CVE Correlations<br/>CVE-2025-1234: fixed<br/>CVE-2025-5678: not affected"]

    style Instance fill:#27AE60,color:#fff
    style AMI fill:#2E75B6,color:#fff
    style Sig fill:#1B2A4A,color:#fff
```

**What an auditor sees when they pull the thread:**

Starting from any running instance, they can follow the chain to see: the AMI it booted from, the cryptographic signature proving it passed the quality gate, who approved the AMI (and that the approver was different from the builder), what vulnerabilities and secrets were scanned for, what the CIS hardening score was, who triggered the build, what Git commit and Packer template produced it, what base image it was built on, and who supplies that base image and when it reaches end-of-life. Every link in this chain is an immutable, hash-chained record in the datalake, protected by S3 Object Lock and independently verifiable.

---

## 14. Incident Response — Image Compromise

Vulnerability remediation (finding a CVE and patching it) is a routine pipeline operation. Image compromise — discovering that an AMI contains malware, a backdoor, or evidence of supply chain attack — is an incident that requires a different, faster, more aggressive response. SOC 2 CC7.3/CC7.4 and ISO 27001 A.5.24–A.5.28 require a defined incident response process covering containment, eradication, recovery, and communication.

```mermaid
flowchart TD
    Detect["🚨 Compromise detected<br/>(threat intel / scan / alert)"]
    Detect --> Trigger["Trigger CompromiseResponseWorkflow<br/>(Temporal)"]

    subgraph Contain["Phase 1 — Containment (minutes)"]
        direction TB
        C1["Quarantine AMI<br/>(status → COMPROMISED)"]
        C1 --> C2["Remove from Karpenter<br/>constraints + SCP tag"]
        C2 --> C3["Isolate affected instances<br/>(apply quarantine SG:<br/>deny all egress)"]
        C3 --> C4["Snapshot affected instances<br/>(forensic preservation)"]
    end

    subgraph Eradicate["Phase 2 — Eradication (hours)"]
        direction TB
        E1["Identify all instances<br/>on compromised AMI<br/>(datalake query)"]
        E1 --> E2["Initiate rolling replacement<br/>to last known-good AMI"]
        E2 --> E3["Verify replacement complete<br/>(fleet reconciliation)"]
    end

    subgraph Recover["Phase 3 — Recovery"]
        direction TB
        R1["Verify fleet state<br/>(no compromised AMIs running)"]
        R1 --> R2["Root cause analysis<br/>(how did this pass the pipeline?)"]
        R2 --> R3["Remediate pipeline gap<br/>(new scan rule / policy)"]
    end

    subgraph Communicate["Phase 4 — Communication"]
        direction TB
        N1["Security team notified<br/>(immediate)"]
        N1 --> N2["Management briefing<br/>(within 4 hours)"]
        N2 --> N3["Regulatory notification<br/>(if required, per legal)"]
    end

    Trigger --> Contain
    Contain --> Eradicate
    Eradicate --> Recover
    Contain --> Communicate

    style Detect fill:#C0392B,color:#fff
```

**`CompromiseResponseWorkflow` — automated steps:**

The workflow automates what can be safely automated and creates human checkpoints where judgment is needed:

| Step | Automated? | Description |
|---|---|---|
| Quarantine AMI | ✅ Yes | Set status to `COMPROMISED`, remove SCP tag, remove from Karpenter constraints. No new launches possible. |
| Isolate instances | ✅ Yes | Apply a quarantine security group (deny all egress except logging) to all instances running the compromised AMI. Instances stay running for forensics but cannot communicate outbound. |
| Snapshot instances | ✅ Yes | Create EBS snapshots of all affected instances before any termination. These are forensic evidence. |
| Blast radius assessment | ✅ Yes | Query the datalake for every instance, account, and region running the compromised AMI. Produce an impact report. |
| Rolling replacement | ⚠️ Semi | The workflow identifies the last known-good AMI for the same image family and initiates replacement. A human must approve the replacement target. |
| Root cause analysis | ❌ No | Requires human investigation. The workflow creates a ticket/document with all relevant evidence (build log, scan results, SBOM, fleet impact) pre-assembled. |
| Communication | ⚠️ Semi | Automated notifications to security team and management. Regulatory notification requires legal sign-off. |

**Forensic evidence preservation:**

All actions taken during the compromise response are recorded as immutable datalake events with type `incident.response`. The instance snapshots, quarantine timestamps, replacement records, and communication logs form a complete incident record that satisfies SOC 2 CC7.4's requirement for documented incident response with containment, eradication, and recovery evidence.

---

## 15. Technology Choices

| Component | Technology | Why This, Not That |
|---|---|---|
| **Image builder** | Packer | Multi-cloud. Same template language for AMIs, GCE images, and Azure images. Battle-tested. |
| **SBOM generator** | syft (Anchore) | Produces CycloneDX and SPDX. Runs offline against mounted volumes. Open source. |
| **Vulnerability scanner** | Grype (Anchore) | Scans SBOMs directly (no running instance needed). Offline-capable. Pairs with syft. |
| **Secrets scanner** | truffleHog | Filesystem scanning for embedded credentials. High-entropy detection + known secret patterns. Open source. |
| **Image signing** | cosign (Sigstore) | Keyless or key-based signing. In-toto attestation support. Becoming industry standard. Open source. |
| **CIS benchmarking** | InSpec / Lunar | Automated CIS benchmark profiles. Machine-readable output for quality gate evaluation. |
| **Orchestrator** | Temporal | Durable workflows, exactly-once activities, built-in retry + replay. Far superior to cron + scripts for compliance evidence. Not Step Functions because not cloud-agnostic. |
| **Metadata store** | PostgreSQL (+ pgaudit) | Mature, well-understood, excellent Trino connector. pgaudit for DML audit logging. Not DynamoDB because vendor lock-in. |
| **Event streaming** | Apache Kafka | Durable, ordered, replayable event log. Kafka topics are themselves an audit trail. Not Kinesis because vendor lock-in. |
| **Datalake storage** | S3 + Parquet + Object Lock | Cost-effective, immutable, columnar format excellent for analytical queries. Object Lock provides WORM enforcement. Standard across all clouds. |
| **Query engine** | Trino | Federated queries across PostgreSQL + S3 Parquet. SQL interface for compliance engineers who don't want to learn a proprietary query language. Not Athena because vendor lock-in. |
| **Secrets management** | HashiCorp Vault | Dynamic secrets, auto-rotation, cloud-agnostic. Not AWS Secrets Manager because vendor lock-in. |
| **Language** | Go | Temporal has first-class Go SDK. Strong typing, single binary deployment, excellent AWS SDK. |

---

## 16. Deployment Topology

```mermaid
flowchart TD
    subgraph K8s["Kubernetes Cluster (Hub Account)"]
        subgraph TemporalNS["namespace: temporal"]
            TS["Temporal Server<br/>(3 replicas)"]
            TUI["Temporal Web UI"]
        end

        subgraph StrataNS["namespace: strata"]
            BW["build-workers<br/>(3 pods)"]
            SW["scan-workers<br/>(5 pods)"]
            RW["register-workers<br/>(3 pods)"]
            DW["deploy-workers<br/>(2 pods)"]
            API2["strata-api<br/>(3 pods)"]
            Reconciler["fleet-reconciler<br/>(1 pod)"]
        end

        subgraph DataNS["namespace: data"]
            PGCluster["PostgreSQL<br/>(primary + 2 replicas)"]
            KafkaCluster["Kafka<br/>(3 brokers)"]
            TrinoCluster["Trino<br/>(coordinator + 2 workers)"]
        end

        subgraph MonNS["namespace: monitoring"]
            Grafana2["Grafana"]
            Prom["Prometheus"]
        end
    end

    BW & SW & RW & DW --> TS
    BW & SW & RW --> KafkaCluster
    RW --> PGCluster
    TrinoCluster --> PGCluster
    API2 --> TrinoCluster
    Grafana2 --> Prom
    Prom --> TS & KafkaCluster & PGCluster
```

The entire Strata system runs within a single Kubernetes cluster in the hub account. Worker pods are separated by namespace and IAM role (via IRSA / pod identity). Data components (PostgreSQL, Kafka, Trino) can be self-managed or use managed services (RDS, MSK, etc.) — the application doesn't care, it connects via standard protocols.

---

## 17. Disaster Recovery

The Strata pipeline protects the AMI fleet's compliance posture. But if Strata itself fails, compliance evidence is at risk. ISO 27001 A.5.30 (ICT readiness for business continuity) explicitly requires continuity planning for critical information systems — and a system that produces audit evidence is, by definition, critical.

```mermaid
flowchart TD
    subgraph Components["Strata Components"]
        PG3["PostgreSQL<br/>Metadata Store"]
        K3["Kafka<br/>Event Bus"]
        S3_3["S3<br/>Datalake + Artefacts"]
        T3["Temporal<br/>Server"]
    end

    subgraph Protection["Protection Mechanisms"]
        PG3 --> PGP["Point-in-time recovery<br/>Continuous WAL archival<br/>Cross-region read replica"]
        K3 --> KP["Topic replication factor ≥ 3<br/>MirrorMaker to DR region"]
        S3_3 --> S3P2["Cross-region replication<br/>Object Lock (WORM)<br/>Versioning enabled"]
        T3 --> TP["Temporal persistence in PG<br/>(covered by PG backup)<br/>Workflow definitions in Git"]
    end

    subgraph Targets["Recovery Targets"]
        RPO["RPO: 1 hour (PostgreSQL)<br/>RPO: 0 (S3, Kafka)"]
        RTO["RTO: 4 hours (full pipeline)<br/>RTO: 0 (query layer via replica)"]
    end

    Protection --> Targets
```

**RPO/RTO targets:**

| Component | RPO | RTO | Mechanism |
|---|---|---|---|
| PostgreSQL | 1 hour | 4 hours | Continuous WAL archival to S3. Point-in-time recovery to any second within the retention window. Cross-region read replica for query continuity. |
| Kafka | 0 (within replication) | 2 hours | Topic replication factor ≥ 3 across availability zones. MirrorMaker 2 replication to DR region for catastrophic failure. |
| S3 (Parquet + artefacts) | 0 | 0 | Cross-region replication (CRR) enabled. Object Lock prevents deletion. Even if the primary region is lost, all data is available in the DR region. |
| Temporal Server | 1 hour | 4 hours | Temporal's persistence layer runs on PostgreSQL, so it's covered by the PostgreSQL backup strategy. Workflow definitions are in Git. Workers are stateless and can be redeployed from container images. |
| Trino | N/A (stateless) | 30 minutes | Trino is a stateless query engine. Recovery means redeploying the coordinator and workers and pointing them at the PostgreSQL replica and S3 DR bucket. |

**Recovery testing:**

DR procedures are tested quarterly. Each test simulates the loss of a specific component and measures actual recovery time against the RTO target. Test results are recorded in the datalake as `dr.test` events — the compliance system produces evidence of its own resilience.

**Degraded mode operation:**

If the pipeline is unavailable but the datalake is intact, auditors can still query historical compliance state via Trino against the S3 read replica. This means a pipeline outage does not block an in-progress audit. If the pipeline and datalake are both unavailable, the Git repository containing Packer templates, workflow definitions, and quality gate configurations serves as the last-resort source of truth for how the pipeline was configured.

---

## 18. POC → Production Roadmap

```mermaid
gantt
    title Strata — POC to Production
    dateFormat  YYYY-MM-DD
    axisFormat  %b %Y

    section POC (Weekend)
    Temporal + single build workflow     :poc1, 2026-03-08, 2d
    Grype scan + PostgreSQL metadata     :poc2, after poc1, 1d
    Trino query against S3 Parquet       :poc3, after poc2, 1d

    section Phase 1 — MVP
    Full 5-stage pipeline (single region)   :p1a, 2026-03-15, 21d
    Quality gate engine + secrets scanning  :p1b, 2026-03-15, 14d
    Image signing (cosign) integration      :p1c, 2026-03-15, 14d
    S3 Object Lock + hash chain             :p1d, 2026-03-15, 10d
    Formal approval mechanism with SoD      :p1e, 2026-03-22, 10d
    Emergency change workflow               :p1f, 2026-03-28, 5d
    Basic Grafana dashboard                 :p1g, after p1b, 7d
    Hub-and-spoke for 1 spoke account       :p1h, after p1a, 7d

    section Phase 2 — Multi-Account
    Cross-account AMI sharing + SCPs        :p2a, after p1h, 14d
    CVE re-scan workflow (CVEWatchWorkflow) :p2b, after p2a, 10d
    Fleet state telemetry from spokes       :p2c, after p2a, 14d
    Karpenter constraint automation         :p2d, after p2c, 7d
    Drift detection + alerting              :p2e, after p2d, 7d
    Periodic access review workflow         :p2f, after p2a, 7d
    Base image / supplier tracking          :p2g, after p2b, 7d
    Strata DR / backup strategy             :p2h, after p2a, 10d

    section Phase 3 — Compliance Ready
    Compromise response runbook + workflow  :p3a, after p2e, 10d
    Historical query validation             :p3b, after p3a, 14d
    Datalake integrity verification testing :p3c, after p3b, 7d
    Audit report generation                 :p3d, after p3c, 7d
    SOC 2 evidence collection dry run       :p3e, after p3d, 14d
    Retention policy implementation         :p3f, after p3e, 7d

    section Phase 4 — Multi-Cloud (Future)
    GCP image builder integration           :p4a, after p3f, 30d
    Azure image builder integration         :p4b, after p4a, 30d
```

**POC scope (single weekend):** Stand up Temporal locally, implement a single build workflow that runs Packer, generates an SBOM with syft, scans with Grype, and writes metadata to PostgreSQL. Write the results to S3 as Parquet. Query them via Trino. This proves the core data flow end-to-end.

**MVP scope (Phase 1):** Full five-stage pipeline running in a single region against a single spoke account. Quality gates enforced. Dashboard showing current fleet state. This is enough to start generating compliance evidence.

**Multi-account scope (Phase 2):** Hub-and-spoke model fully operational. Fleet telemetry flowing from all spoke accounts. Karpenter constrained to approved AMIs. Drift detection live. This is where the system starts delivering real compliance value.

**Compliance-ready scope (Phase 3):** Historical queries validated against audit scenarios. Report generation automated. A dry-run SOC 2 evidence collection proves the system can satisfy a Type II examination window. Retention policies enforced for 7-year SOX compliance.

---

## Related Documents

- **[Compliance Question Bank](compliance-question-bank.md)** — 60 audit-ready questions this architecture answers
- **[Appendix B — Control Mapping](appendix-b-control-mapping.md)** — Actual framework controls and how the pipeline satisfies them
