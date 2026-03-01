# AMI Pipeline — Compliance Question Bank

> **SOX · SOC 2 · ISO/IEC 27001 · Cyber Essentials**
>
> 60 audit-ready questions enabled by historical and real-time machine image analysis
>
> _DRAFT — March 2026 · Project Strata / Sediment_

---

## 1. Executive Summary

This document catalogues **60 compliance questions** that a well-instrumented AMI (Amazon Machine Image) pipeline with a supporting datalake can answer. These questions map directly to control requirements across four frameworks: **SOX IT General Controls**, **SOC 2 Trust Service Criteria**, **ISO/IEC 27001 Information Security Management Systems**, and the **UK Cyber Essentials** scheme.

The questions are organised by the five pipeline stages (Build, Scan, Register, Deploy, Retire) plus a set of cross-cutting concerns. Each question is tagged with the frameworks it satisfies, the pipeline stage that produces the evidence, and the risk level if the question cannot be answered.

Without a system like this, organisations relying on ad-hoc image management (e.g., Karpenter pulling latest AMIs without governance) face significant audit risk. The inability to answer these questions historically and in real time exposes the organisation to **material weakness findings** (SOX), **qualified opinions** (SOC 2), **non-conformance** (ISO 27001), and **certification failure** (Cyber Essentials).

---

## 2. Framework Context

Each framework places specific demands on infrastructure lifecycle management. The following summarises the relevant control domains and the risk of non-compliance in the absence of an automated, auditable AMI pipeline.

| Framework | Risk of Non-Compliance Without This System |
|---|---|
| **SOX (IT General Controls)** | Inadequate change management evidence; inability to prove segregation of duties; missing audit trails for financial system infrastructure; material weakness finding risk. |
| **SOC 2 (Trust Service Criteria)** | Failure to demonstrate logical access controls, system operations monitoring, change management, and risk mitigation; qualified audit opinion risk. |
| **ISO/IEC 27001 (ISMS)** | Non-conformance with Annex A controls for asset management (A.8), operations security (A.12), secure development (A.14), and supplier relationships (A.15); audit non-conformity and certification risk. |
| **Cyber Essentials** | Failure to demonstrate secure configuration, patch management within 14 days of critical CVE, and boundary firewalls/internet gateways controls; certification failure. |

> See **[Appendix B — Compliance Control Mapping](appendix-b-control-mapping.md)** for the actual control text, auditor evaluation criteria, and precise pipeline evidence for each control.

---

## 3. Pipeline Architecture Recap

The questions in this document assume a five-stage pipeline architecture, as documented in the Strata/Sediment design:

```mermaid
flowchart LR
    subgraph Build["① Build"]
        B1[Packer Template]
        B2[SBOM Generation — syft]
        B3[Immutable Build Log]
    end

    subgraph Scan["② Scan"]
        S1[Vulnerability Scan — Grype/Trivy]
        S2[CIS Benchmark Validation]
        S3[Quality Gate Enforcement]
    end

    subgraph Register["③ Register"]
        R1[PostgreSQL Metadata]
        R2[Kafka Event Stream]
        R3[S3 Parquet — Trino Queryable]
    end

    subgraph Deploy["④ Deploy"]
        D1[Hub → Spoke Distribution]
        D2[Karpenter/ASG Constraint]
        D3[Fleet Reconciliation]
    end

    subgraph Retire["⑤ Retire"]
        E1[EOL Tracking]
        E2[Deprecation Enforcement]
        E3[Artefact Retention]
    end

    Build --> Scan --> Register --> Deploy --> Retire
```

- **Build**: Packer-based AMI creation with SBOM generation (syft), executed in dedicated build accounts, producing immutable artefacts.
- **Scan**: Automated vulnerability scanning (Grype/Trivy), CIS benchmark validation, and quality gate enforcement before promotion.
- **Register**: Metadata written to PostgreSQL, events streamed via Kafka, queryable via Trino over S3 Parquet files. Append-only, immutable records.
- **Deploy**: AMIs distributed to spoke accounts via hub-and-spoke model. Karpenter/ASG constrained to registry-approved images only.
- **Retire**: End-of-life tracking, automated deprecation enforcement, and artefact retention for compliance periods.

The datalake enables both **real-time queries** (current fleet state) and **historical analysis** (point-in-time compliance snapshots), which is the foundation for answering every question in this document.

---

## 4. Build Stage Questions

These questions address provenance, reproducibility, and integrity of the image creation process. They are critical for SOX change management controls and SOC 2 system operations criteria.

| # | Compliance Question | Framework(s) | Pipeline Stage | Risk Without |
|---|---|---|---|---|
| 1 | Which base OS image and version was used to produce this AMI, and was it sourced from an approved, hardened golden image? | SOX, SOC 2, ISO 27001, CE | Build | **Critical** |
| 2 | Is there a complete Software Bill of Materials (SBOM) for every AMI built in the last N months, and can we reproduce it on demand? | SOX, SOC 2, ISO 27001 | Build | **Critical** |
| 3 | Was the AMI build process executed through an approved CI/CD pipeline with no manual intervention, and can we prove it? | SOX, SOC 2 | Build | **Critical** |
| 4 | What Packer template version and Git commit SHA were used for each AMI build? | SOX, ISO 27001 | Build | High |
| 5 | Were all build-time dependencies fetched from approved internal mirrors/registries rather than public internet sources? | SOC 2, CE | Build | High |
| 6 | Can we produce an immutable, tamper-evident build log for every AMI created in the last 12 months? | SOX, SOC 2 | Build | **Critical** |
| 7 | Were all build-time secrets (AWS credentials, API keys) injected via a secrets manager and never baked into the image? | SOC 2, CE | Build | **Critical** |
| 8 | How long does it take from code commit to a production-ready AMI, and does this meet our SLA for critical patch response? | SOC 2, CE | Build | High |
| 9 | Was the AMI build environment itself ephemeral and destroyed after the build completed? | SOC 2 | Build | High |
| 10 | Is there a chain of custody record linking every AMI to the human or service account that initiated the build? | SOX, SOC 2 | Build | **Critical** |

### 4.1 Controls at Risk Without Build-Stage Telemetry

Without immutable build records in the datalake, the organisation cannot satisfy SOX ITGC requirements for change management evidence (CC8.1). Auditors will ask for proof that infrastructure changes followed an approved process, and without build provenance, every AMI in the fleet becomes an unexplained change. SOC 2 CC6.1 (logical access) and CC7.1 (system operations) both require evidence that system components are deployed from controlled sources. Cyber Essentials requires that all software installed on devices in scope comes from known, trusted sources.

---

## 5. Scan Stage Questions

These questions address vulnerability management, configuration hardening, and quality gate enforcement. They are the primary evidence source for demonstrating proactive risk management.

| # | Compliance Question | Framework(s) | Pipeline Stage | Risk Without |
|---|---|---|---|---|
| 11 | What CVEs existed in this AMI at the time it was promoted to production, and were all critical/high CVEs reviewed and accepted? | SOX, SOC 2, CE | Scan | **Critical** |
| 12 | Did this AMI pass CIS benchmark hardening checks before deployment, and what was its compliance score? | SOC 2, CE | Scan | **Critical** |
| 13 | Were all quality gates (vulnerability thresholds, compliance scores, package allow-lists) enforced automatically with no manual overrides? | SOX, SOC 2 | Scan | **Critical** |
| 14 | Can we produce a vulnerability delta between any two AMI versions to show what was remediated between releases? | SOC 2, ISO 27001 | Scan | High |
| 15 | What is the mean time between a CVE being published and it being remediated across our fleet (MTTR for vulnerabilities)? | SOC 2, CE | Scan | **Critical** |
| 16 | Were any AMIs promoted to production with known critical vulnerabilities, and if so, was there a documented risk acceptance? | SOX, SOC 2 | Scan | **Critical** |
| 17 | For any given date in the past 12 months, can we enumerate every CVE present across our running fleet? | SOX, SOC 2, CE | Scan | **Critical** |
| 18 | Are scan results stored immutably so they cannot be retroactively altered to hide findings? | SOX, SOC 2 | Scan | **Critical** |
| 19 | Were open-source licence obligations identified and reviewed during the scan phase? | ISO 27001 | Scan | High |
| 20 | Can we demonstrate that scanning tools themselves are kept up to date with the latest vulnerability databases? | SOC 2, CE | Scan | High |

### 5.1 Controls at Risk Without Scan-Stage Telemetry

The scan stage produces the evidence required by SOC 2 CC7.1 (monitoring) and CC7.2 (anomaly detection). Without historical scan data, the organisation cannot demonstrate vulnerability remediation velocity, which is a key metric auditors evaluate. Cyber Essentials has a hard requirement: critical patches must be applied within 14 days. Without timestamped scan-to-deploy tracking, proving compliance with this window is impossible. SOX auditors will flag the absence of vulnerability management evidence as a deficiency in IT general controls.

---

## 6. Register Stage Questions

The metadata registry is the backbone of auditability. These questions address whether the organisation maintains a single, immutable source of truth for image lifecycle state.

| # | Compliance Question | Framework(s) | Pipeline Stage | Risk Without |
|---|---|---|---|---|
| 21 | Is there a single source of truth (metadata registry) that records the full lifecycle state of every AMI ever built? | SOX, SOC 2, ISO 27001 | Register | **Critical** |
| 22 | Can we query which AMIs are currently approved for production use vs. deprecated vs. retired? | SOX, SOC 2 | Register | **Critical** |
| 23 | Is the metadata registry append-only, ensuring historical records cannot be modified or deleted? | SOX | Register | **Critical** |
| 24 | Can we trace from a running EC2 instance back to the exact AMI, its SBOM, scan results, build log, and approval chain? | SOX, SOC 2, ISO 27001 | Register | **Critical** |
| 25 | Are AMI promotion decisions (dev → staging → production) recorded with timestamps, approvers, and justification? | SOX, SOC 2 | Register | **Critical** |
| 26 | Is there an automated mechanism to flag and quarantine AMIs when a new critical CVE is published that affects them? | SOC 2, CE | Register | High |
| 27 | Can the registry answer: "Which teams/services consumed this AMI?" for impact analysis during an incident? | SOC 2, ISO 27001 | Register | High |
| 28 | Are AMI metadata records replicated across regions/clouds to ensure availability for compliance queries? | SOC 2 | Register | High |
| 29 | Does the registry enforce naming conventions and tagging standards that tie AMIs to cost centres and business owners? | SOX | Register | High |
| 30 | Can we produce a complete audit trail of every state transition for any AMI on demand within minutes? | SOX, SOC 2 | Register | **Critical** |

### 6.1 Controls at Risk Without a Metadata Registry

The registry is what transforms a collection of pipeline tools into an auditable system. Without it, there is no way to answer the fundamental auditor question: "Show me the state of your infrastructure on [date]." SOX requires that IT systems supporting financial reporting have documented, queryable change histories. SOC 2 CC6.8 requires lifecycle management of system components. ISO 27001 Annex A.8 (Asset Management) requires an inventory of information assets with designated owners, and A.12.1.2 (Change Management) requires that changes to systems are controlled. Without the registry, all of these controls fail.

---

## 7. Deploy Stage Questions

Deploy-stage questions address runtime governance: ensuring that only approved images run in production, and that deployment decisions are traceable and segregated from build decisions.

| # | Compliance Question | Framework(s) | Pipeline Stage | Risk Without |
|---|---|---|---|---|
| 31 | Can we prove that only registry-approved AMIs are running in production at any given point in time? | SOX, SOC 2, CE | Deploy | **Critical** |
| 32 | When Karpenter or an ASG launches a new node, is there an automated check that the AMI it selects is still approved and not deprecated? | SOC 2, CE | Deploy | **Critical** |
| 33 | How many distinct AMI versions are running across the fleet right now, and do any exceed our maximum version sprawl policy? | SOC 2 | Deploy | High |
| 34 | Can we demonstrate that AMI deployments to production require separate approval from the build/scan stages (segregation of duties)? | SOX | Deploy | **Critical** |
| 35 | If a critical CVE is discovered, how quickly can we identify every affected running instance and initiate a rolling replacement? | SOC 2, CE | Deploy | **Critical** |
| 36 | Is there a deployment record for every instance showing which AMI it booted from, when it was launched, and in which account/region? | SOX, SOC 2 | Deploy | **Critical** |
| 37 | Can we prove that production AMI deployments are gated by change management approvals in environments that require them? | SOX, SOC 2 | Deploy | **Critical** |
| 38 | Are deployment rollback procedures tested and documented, and can we show evidence of rollback capability? | SOC 2, ISO 27001 | Deploy | High |
| 39 | Do we enforce that non-production environments use the same AMI pipeline (not ad-hoc images), ensuring parity? | SOC 2, ISO 27001 | Deploy | High |
| 40 | Can we produce a fleet-wide attestation report showing every running instance, its AMI, age, and compliance status? | SOX, SOC 2, CE | Deploy | **Critical** |

### 7.1 Controls at Risk Without Deploy-Stage Telemetry

SOX segregation of duties (CC6.1, CC6.3) is impossible to demonstrate without deploy-stage records that are separate from build-stage records and show distinct approvers. Without deployment telemetry, the organisation cannot perform incident response effectively — a SOC 2 CC7.3 and CC7.4 requirement. Cyber Essentials requires that organisations know what is running on their estate; without deployment records tied to approved images, the organisation cannot demonstrate this for infrastructure-as-code environments where instances are ephemeral.

---

## 8. Retire Stage Questions

Retirement questions address end-of-life governance, ensuring stale images are removed from circulation and that compliance evidence is retained for the required periods.

| # | Compliance Question | Framework(s) | Pipeline Stage | Risk Without |
|---|---|---|---|---|
| 41 | Are deprecated AMIs automatically prevented from being used for new launches after their end-of-life date? | SOC 2, CE | Retire | **Critical** |
| 42 | Can we show a historical timeline of every AMI's lifecycle from creation through retirement? | SOX, SOC 2, ISO 27001 | Retire | High |
| 43 | Are teams notified in advance when AMIs they depend on are approaching end-of-life? | SOC 2, ISO 27001 | Retire | High |
| 44 | Is there an enforcement mechanism that prevents running instances on retired AMIs beyond a grace period? | SOC 2, CE | Retire | **Critical** |
| 45 | Can we prove that retired AMI artefacts (scan results, SBOMs, build logs) are retained for the required compliance retention period? | SOX, SOC 2 | Retire | **Critical** |
| 46 | Do we track the reason for each AMI retirement (superseded, vulnerability, end-of-support, policy change)? | ISO 27001 | Retire | High |
| 47 | Can we demonstrate that no AMI has been running in production beyond its maximum allowed age? | SOC 2, CE | Retire | **Critical** |
| 48 | Is there a metric for fleet freshness — the percentage of instances running an AMI built within the last N days? | SOC 2, CE | Retire | High |

### 8.1 Controls at Risk Without Retire-Stage Telemetry

Without retirement tracking, version sprawl becomes invisible. Auditors finding instances running 18-month-old AMIs with unpatched CVEs will flag this as a critical finding across all four frameworks. SOX requires that retired systems are decommissioned per policy. SOC 2 CC6.5 addresses disposal of system components. Cyber Essentials requires that unsupported software is removed or isolated. ISO 27001 A.8.3 (Media Handling) and A.11.2.7 (Secure Disposal) require controlled retirement and disposal of assets, including machine images containing sensitive configurations.

---

## 9. Cross-Cutting Questions

These questions span the entire pipeline and address systemic concerns like end-to-end provenance, separation of duties, and the ability to produce compliance snapshots on demand.

| # | Compliance Question | Framework(s) | Pipeline Stage | Risk Without |
|---|---|---|---|---|
| 49 | Can we produce a point-in-time compliance snapshot for any historical date showing fleet state, vulnerabilities, and approvals? | SOX, SOC 2 | All | **Critical** |
| 50 | Is there end-to-end provenance from a running container/instance back through every pipeline stage to the original source code commit? | SOX, SOC 2, ISO 27001 | All | **Critical** |
| 51 | Are all pipeline actions (builds, scans, promotions, deployments, retirements) logged to a tamper-evident audit trail? | SOX, SOC 2 | All | **Critical** |
| 52 | Can we demonstrate separation of duties — no single person can build, approve, and deploy an AMI? | SOX | All | **Critical** |
| 53 | Is there multi-account governance ensuring spoke accounts can only consume (never build) AMIs? | SOX, SOC 2 | All | High |
| 54 | Can we show that the pipeline itself is subject to change management (infrastructure-as-code, reviewed PRs)? | SOX, SOC 2, ISO 27001 | All | High |
| 55 | Are pipeline credentials rotated automatically and scoped to least-privilege per stage? | SOC 2, CE | All | High |
| 56 | Can we generate a board-ready compliance dashboard showing fleet vulnerability posture, AMI age distribution, and remediation velocity? | SOX, SOC 2 | All | High |
| 57 | Do we have alerting for anomalies such as AMIs deployed outside the pipeline, unapproved accounts launching instances, or scan bypasses? | SOC 2, CE | All | **Critical** |
| 58 | If an auditor asks "What was running in production on [date] and what vulnerabilities did it have?", can we answer in under an hour? | SOX, SOC 2, CE | All | **Critical** |
| 59 | Can we demonstrate that our image management practices satisfy ISO 27001 Annex A controls for asset management (A.8), technical vulnerability management (A.12.6), secure development (A.14.2), and change management (A.12.1.2)? | ISO 27001 | All | High |
| 60 | Do we maintain evidence that our software supply chain controls meet Cyber Essentials requirements for secure configuration and patch management? | CE | All | **Critical** |

### 9.1 Controls at Risk Without End-to-End Observability

Cross-cutting questions represent the highest-value capabilities of the datalake. The ability to answer question 58 — "What was running on [date] and what vulnerabilities did it have?" — within an hour is the difference between a clean audit and a qualified opinion. SOX auditors expect this capability for IT systems supporting financial reporting. SOC 2 Type II audits evaluate this capability over a sustained period. Without the datalake providing historical query capability, the organisation is reduced to manual evidence gathering which is slow, error-prone, and unlikely to satisfy audit timelines.

---

## 10. Datalake Requirements to Enable These Questions

Answering these 60 questions requires a datalake with specific characteristics:

```mermaid
flowchart TD
    subgraph Ingestion["Append-Only Ingestion"]
        I1["Pipeline Events<br/>(builds, scans, promotions, deployments)"]
        I2["Fleet State Events<br/>(instance launches, terminations)"]
        I3["External Feeds<br/>(CVE databases, EOL notices)"]
    end

    subgraph Storage["Tiered Storage"]
        S1["Hot Tier — PostgreSQL<br/>Recent 18 months · Low-latency queries"]
        S2["Warm Tier — S3 Parquet<br/>Full history · Trino-queryable"]
    end

    subgraph Query["Query Patterns"]
        Q1["Real-time: Current fleet state"]
        Q2["Historical: Point-in-time snapshots"]
        Q3["Analytical: MTTR, fleet freshness, version sprawl"]
        Q4["Forensic: End-to-end provenance chains"]
    end

    subgraph Streaming["Real-Time Streaming"]
        K1["Kafka Topics<br/>Drift detection · CVE correlation · Anomaly alerts"]
    end

    I1 & I2 & I3 --> S1 & S2
    S1 --> Q1 & Q3
    S2 --> Q2 & Q4
    I1 & I2 & I3 --> K1
    K1 --> Q1
```

- **Append-only ingestion**: All pipeline events must be written as immutable records. No updates, no deletes. This satisfies SOX tamper-evidence requirements.
- **Temporal querying**: The datalake must support point-in-time queries (e.g., "fleet state as of 2025-02-15"). Trino over time-partitioned Parquet files on S3 enables this.
- **Real-time streaming**: Kafka-based event streaming enables real-time dashboards and alerting for drift detection and anomaly identification.
- **Cross-entity joins**: The schema must support joining build records to scan results to deployment events to running instances, enabling end-to-end provenance queries.
- **Retention policies**: Data must be retained for the longest applicable compliance period (typically 7 years for SOX, 12 months minimum for SOC 2 Type II audit windows).
- **Access controls**: The datalake itself must have RBAC, ensuring auditors get read-only access and pipeline operators cannot modify historical records.

---

## 11. Implementation Prioritisation

Not all 60 questions need to be answerable on day one. The following prioritisation is recommended:

```mermaid
gantt
    title Implementation Phases
    dateFormat  YYYY-MM-DD
    axisFormat  %b %Y

    section Phase 1 — Immediate
    Build-stage critical (Q1-3, 6-7, 10)       :p1a, 2026-04-01, 30d
    Scan-stage critical (Q11-13, 15-18)         :p1b, 2026-04-01, 30d

    section Phase 2 — Within 90 Days
    Register critical (Q21-25, 30)              :p2a, after p1a, 60d
    Deploy critical (Q31-37, 40)                :p2b, after p1b, 60d

    section Phase 3 — Within 6 Months
    Cross-cutting (Q49-58)                      :p3a, after p2a, 90d
    Retire + remaining High (Q41-48, others)    :p3b, after p2b, 90d
```

**Phase 1 (Immediate):** Questions rated "Critical" in the Build and Scan stages (questions 1–3, 6–7, 10–13, 15–18). These address the most fundamental audit requirements and represent the highest risk of material findings.

**Phase 2 (Within 90 days):** Register and Deploy critical questions (21–25, 30–37, 40). These complete the end-to-end traceability chain that auditors will expect.

**Phase 3 (Within 6 months):** Cross-cutting and Retire questions, plus all remaining "High" rated questions. These provide the maturity signals that differentiate a compliant organisation from an exceptional one.

---

## 12. Conclusion

These 60 questions represent the compliance surface area that an AMI pipeline with a sufficient datalake can cover. Without this system, each question becomes an audit gap. The questions are not hypothetical — they are representative of what auditors across SOX, SOC 2, ISO 27001, and Cyber Essentials assessments routinely ask of organisations managing cloud infrastructure at scale.

The Strata/Sediment architecture, with its append-only datalake, Temporal-orchestrated workflows, and Trino-queryable historical state, is purpose-built to answer every question in this document. The investment case is straightforward: the cost of building this system is a fraction of the cost of a single material weakness finding, qualified audit opinion, or Cyber Essentials certification failure.
