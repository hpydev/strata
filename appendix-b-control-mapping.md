# Appendix B — Compliance Control Mapping

> **Actual Controls, Requirements, and Pipeline Evidence**
>
> SOX ITGC · SOC 2 TSC · ISO/IEC 27001:2022 Annex A · Cyber Essentials v3.2
>
> Companion document to the [AMI Pipeline Compliance Question Bank](compliance-question-bank.md)
>
> _DRAFT — March 2026 · Project Strata / Sediment_

---

## 1. Purpose of This Document

The Compliance Question Bank (Appendix A) identifies 60 questions the AMI pipeline and datalake can answer. This companion document removes ambiguity by documenting the **actual control text** from each framework, explaining what auditors and assessors evaluate, and showing precisely how the pipeline produces evidence for each control.

This document is structured by framework. For each framework, we provide the relevant control identifier, its official requirement (paraphrased), an explanation of what the control demands in practice, the pipeline stage(s) that produce the evidence, and a cross-reference back to the question numbers in Appendix A.

The goal is simple: anyone reading this document should be able to trace a straight line from a specific compliance control to the pipeline component that satisfies it, with no speculation required.

```mermaid
flowchart LR
    A["Compliance Control<br/>(framework requirement)"] --> B["Pipeline Stage<br/>(evidence producer)"]
    B --> C["Datalake Record<br/>(immutable evidence)"]
    C --> D["Audit Query<br/>(Appendix A question)"]

    style A fill:#1B2A4A,color:#fff
    style B fill:#2E75B6,color:#fff
    style C fill:#27AE60,color:#fff
    style D fill:#E67E22,color:#fff
```

---

## 2. SOX IT General Controls (ITGC)

### 2.1 Overview

The Sarbanes-Oxley Act (SOX) does not prescribe specific IT controls. Instead, SOX Section 404 requires management to assess the effectiveness of internal controls over financial reporting (ICFR). Auditors evaluate IT General Controls (ITGCs) as part of this assessment, typically using the COSO Internal Control Framework or COBIT as reference models. ITGCs are grouped into four domains: **Access to Programs and Data**, **Program Change Management**, **Program Development**, and **Computer Operations**.

For infrastructure like AMIs that underpin financial systems (ERP hosts, database servers, transaction processing), auditors assess whether the organisation can demonstrate controlled, authorised, documented changes to those systems. The AMI pipeline is directly in scope because it governs how the compute infrastructure running financial applications is built, changed, and retired.

```mermaid
flowchart TD
    SOX["SOX Section 404<br/>Internal Controls over Financial Reporting"]
    SOX --> ITGC["IT General Controls"]
    
    ITGC --> APD["Access to<br/>Programs & Data"]
    ITGC --> PCM["Program Change<br/>Management"]
    ITGC --> PD["Program<br/>Development"]
    ITGC --> CO["Computer<br/>Operations"]

    APD --> APD_E["Pipeline Evidence:<br/>RBAC, identity logs,<br/>segregation of duties"]
    PCM --> PCM_E["Pipeline Evidence:<br/>Git SHAs, build logs,<br/>approval records, state transitions"]
    PD --> PD_E["Pipeline Evidence:<br/>Packer templates, SBOMs,<br/>scan results"]
    CO --> CO_E["Pipeline Evidence:<br/>Fleet reconciliation,<br/>drift alerts, EOL enforcement"]

    style SOX fill:#1B2A4A,color:#fff
    style ITGC fill:#2E75B6,color:#fff
```

### 2.2 Access to Programs and Data

This domain requires that access to systems and data supporting financial reporting is restricted to authorised individuals, based on job responsibilities, with appropriate segregation of duties.

#### 2.2.1 What Auditors Evaluate

- That access to build systems, image registries, and deployment tools is restricted to authorised personnel.
- That no single individual can both build and promote an AMI to production (segregation of duties).
- That privileged access (e.g., ability to modify pipeline configurations, override quality gates) is logged and periodically reviewed.
- That service accounts used by the pipeline have least-privilege permissions scoped to their specific function.

#### 2.2.2 Pipeline Evidence

The pipeline's metadata registry records the identity (human or service account) that initiated every build, the approver who authorised every promotion, and the credentials used for every deployment. The datalake stores these records immutably, enabling auditors to query access patterns historically and verify segregation of duties across the entire audit window.

**Appendix A Questions:** 3, 7, 10, 34, 37, 52, 55

---

### 2.3 Program Change Management

This domain requires that changes to IT systems supporting financial reporting are authorised, tested, approved, and documented before implementation.

#### 2.3.1 What Auditors Evaluate

- That there is a formal change request and approval process for infrastructure changes, including AMI updates.
- That changes are tested in non-production environments before production deployment.
- That there is a documented audit trail linking every change to a request, an approval, testing evidence, and a deployment record.
- That emergency changes follow a defined process and are retrospectively approved.
- That rollback procedures exist and are documented.

#### 2.3.2 Pipeline Evidence

Every AMI built by the pipeline is traceable to a Git commit, a Packer template version, and a build request. Quality gates enforce automated testing (vulnerability scans, CIS benchmarks) before promotion. The metadata registry captures every state transition (build → scan → approved → deployed → retired) with timestamps and actor identities. The datalake makes this entire change history queryable for any AMI, at any point in time, within the audit window.

**Appendix A Questions:** 1, 3, 4, 6, 10, 13, 25, 30, 37, 38, 42, 54

---

### 2.4 Computer Operations

This domain requires that IT systems are monitored, backed up, and operated according to defined procedures, with incidents detected and addressed.

#### 2.4.1 What Auditors Evaluate

- That there is monitoring in place to detect when unauthorised or unapproved images are running in production.
- That operational procedures exist for responding to vulnerabilities discovered in running images.
- That there is evidence of regular reviews of the fleet's compliance posture.

#### 2.4.2 Pipeline Evidence

The deploy stage continuously reconciles running instances against the registry of approved AMIs. Kafka-streamed events trigger alerts when drift is detected (instances running unapproved or deprecated images). The datalake enables historical fleet posture queries, and the pipeline's retirement stage enforces end-of-life policies automatically.

**Appendix A Questions:** 31, 32, 33, 35, 36, 40, 41, 44, 47, 49, 56, 57, 58

---

### 2.5 SOX Control-to-Question Summary

| SOX ITGC Domain | Control Requirement | Pipeline Stage | Q#s |
|---|---|---|---|
| Access to Programs and Data | Restrict build/deploy access to authorised personnel; enforce segregation of duties between build and deploy | Build, Deploy | 3, 7, 10, 34, 37, 52, 55 |
| Program Change Management | All AMI changes authorised, tested, approved, and documented with immutable audit trail | Build, Scan, Register | 1, 3, 4, 6, 10, 13, 25, 30, 37, 38, 42, 54 |
| Program Development | New AMI configurations developed through controlled process with defined SDLC stages | Build, Scan | 1, 2, 4, 5, 9, 19 |
| Computer Operations | Production fleet monitored; drift from approved images detected; incidents resolved per procedure | Deploy, Retire | 31–33, 35, 36, 40, 41, 44, 47, 49, 56–58 |

---

## 3. SOC 2 Trust Service Criteria

### 3.1 Overview

SOC 2 is governed by the AICPA Trust Service Criteria (TSC). The Security category (Common Criteria CC1–CC9) is mandatory for all SOC 2 examinations. For an AMI pipeline, the relevant criteria fall primarily within **CC6** (Logical and Physical Access Controls), **CC7** (System Operations), and **CC8** (Change Management). A Type II examination tests whether controls operated effectively over a sustained period (typically 6–12 months), which is precisely why the datalake's historical query capability is essential.

```mermaid
flowchart TD
    SOC2["SOC 2 Type II Examination"]
    SOC2 --> CC6["CC6: Logical &<br/>Physical Access"]
    SOC2 --> CC7["CC7: System<br/>Operations"]
    SOC2 --> CC8["CC8: Change<br/>Management"]

    CC6 --> CC61["CC6.1 — Access Restriction"]
    CC6 --> CC68["CC6.8 — Unauthorised Software"]

    CC7 --> CC71["CC7.1 — Vulnerability Monitoring"]
    CC7 --> CC72["CC7.2 — Anomaly Detection"]
    CC7 --> CC73["CC7.3 — Security Event Evaluation"]
    CC7 --> CC74["CC7.4 — Incident Response"]

    CC8 --> CC81["CC8.1 — Change Lifecycle"]

    style SOC2 fill:#1B2A4A,color:#fff
    style CC6 fill:#2E75B6,color:#fff
    style CC7 fill:#2E75B6,color:#fff
    style CC8 fill:#2E75B6,color:#fff
```

---

### 3.2 CC6: Logical and Physical Access Controls

#### 3.2.1 CC6.1 — Access Restriction and Authentication

**Control requirement:** The entity implements logical access security measures to restrict access to information assets, including authentication mechanisms such as user identification and role-based access.

In the context of the AMI pipeline, this control requires that access to build systems, image registries, deployment tools, and the metadata datalake is restricted. Pipeline service accounts must authenticate via managed credentials (not static keys baked into images). The datalake must enforce read-only access for audit roles.

**Pipeline evidence:** Build-stage records showing secrets injected via vault, never baked. Registry RBAC audit logs. Deployment credentials scoped per-account and auto-rotated.

**Appendix A Questions:** 7, 10, 52, 55

#### 3.2.2 CC6.8 — Prevention of Unauthorised Software

**Control requirement:** The entity implements controls to prevent or detect and address the introduction of unauthorised or malicious software.

This control is directly addressed by the pipeline's scan stage. Every AMI is scanned for known vulnerabilities and malware before promotion. SBOMs provide a complete inventory of installed software, enabling detection of any package not on the approved list. Quality gates prevent images containing unauthorised software from reaching production.

**Pipeline evidence:** SBOM records per AMI. Scan results showing vulnerability counts and severity. Quality gate pass/fail logs with threshold configurations.

**Appendix A Questions:** 1, 2, 5, 11, 13, 16

---

### 3.3 CC7: System Operations

#### 3.3.1 CC7.1 — Vulnerability and Configuration Monitoring

**Control requirement:** The entity implements detection and monitoring measures to identify changes to configurations that could introduce new vulnerabilities, and to identify susceptibilities to newly discovered vulnerabilities.

This is one of the most critical controls for the AMI pipeline. Without continuous monitoring of the fleet's image composition and vulnerability state, the organisation cannot detect when a newly published CVE affects running production systems. The datalake enables this by correlating SBOM data with live vulnerability feeds, and the registry flags affected AMIs in real time via Kafka events.

**Pipeline evidence:** Real-time CVE correlation against fleet SBOMs. Kafka alerts when new critical CVEs match running AMI packages. Historical vulnerability state queryable by date.

**Appendix A Questions:** 11, 14, 15, 17, 20, 26, 35, 57

#### 3.3.2 CC7.2 — Anomaly Detection

**Control requirement:** The entity monitors system components to detect anomalies indicative of malicious acts, natural disasters, and errors, and analyses these anomalies to determine whether they constitute security events.

In the AMI context, anomalies include: instances launched from unapproved AMIs, images deployed without passing quality gates, AMI promotions occurring outside normal change windows, and instances running images past their end-of-life date. The deploy stage's fleet reconciliation and the datalake's drift detection capabilities directly address this control.

**Pipeline evidence:** Drift detection alerts (unapproved images in production). Anomaly logs for pipeline bypass attempts. Fleet age distribution reports showing outliers.

**Appendix A Questions:** 31, 32, 33, 47, 57

#### 3.3.3 CC7.3 — Security Event Evaluation

**Control requirement:** The entity evaluates identified security events to determine whether they could result in a failure to meet objectives, and responds appropriately.

When the pipeline detects a critical CVE affecting production AMIs, the organisation must be able to evaluate the blast radius (which instances, which accounts, which services are affected) and prioritise response. The datalake's cross-entity joins — linking AMIs to scans to deployments to service owners — enable rapid impact analysis.

**Pipeline evidence:** Impact analysis queries: "Given CVE-XXXX-YYYY, which AMIs contain the affected package, and where are they running?" Incident response timelines showing detection-to-remediation metrics.

**Appendix A Questions:** 17, 27, 35, 58

#### 3.3.4 CC7.4 — Incident Response

**Control requirement:** The entity responds to identified security incidents through a defined process including containment, eradication, and recovery, and communicates the incident to relevant parties.

The pipeline's registry enables automated quarantine of affected AMIs (marking them as deprecated/blocked). The deploy stage can trigger rolling replacements of affected instances. The datalake provides the forensic record: which AMIs were affected, when they were deployed, and when they were replaced.

**Pipeline evidence:** AMI quarantine records with timestamps. Rolling replacement logs. MTTR (Mean Time to Remediate) metrics derived from datalake queries.

**Appendix A Questions:** 15, 26, 35, 38

---

### 3.4 CC8: Change Management

#### 3.4.1 CC8.1 — System Change Lifecycle

**Control requirement:** The entity authorises, designs, develops, configures, documents, tests, approves, and implements changes to infrastructure, data, software, and procedures needed to meet its objectives.

CC8.1 is the broadest change management control and the one most directly addressed by the AMI pipeline. Every stage of the pipeline maps to a phase of this control:

```mermaid
flowchart LR
    CC81["CC8.1 Change Lifecycle Phases"]

    CC81 --> Auth["Authorise<br/>↓<br/>Build initiation<br/>with identity"]
    CC81 --> Design["Design & Develop<br/>↓<br/>Packer template<br/>+ Git commit"]
    CC81 --> Test["Test<br/>↓<br/>Scan stage:<br/>vuln scan + CIS"]
    CC81 --> Approve["Approve<br/>↓<br/>Promotion record<br/>with approver"]
    CC81 --> Impl["Implement<br/>↓<br/>Deploy to<br/>spoke accounts"]
    CC81 --> Doc["Document<br/>↓<br/>Registry metadata<br/>+ datalake"]

    style CC81 fill:#2E75B6,color:#fff
```

The datalake makes the entire lifecycle queryable, which is exactly what a SOC 2 Type II auditor needs to verify operational effectiveness over the examination period.

**Pipeline evidence:** End-to-end lifecycle records for every AMI: commit SHA → build log → scan results → approval record → deployment event → retirement date. All queryable via Trino across the full Type II window.

**Appendix A Questions:** 1–6, 8, 10, 13, 24, 25, 30, 37, 39, 42, 50, 54

---

### 3.5 SOC 2 Control-to-Question Summary

| TSC ID | Name | What It Requires (Summary) | Pipeline Stage | Q#s |
|---|---|---|---|---|
| CC6.1 | Access Restriction | Restrict access to information assets via authentication, RBAC, least privilege | Build, Deploy | 7, 10, 52, 55 |
| CC6.8 | Unauthorised Software | Prevent/detect introduction of unauthorised or malicious software | Scan, Register | 1, 2, 5, 11, 13, 16 |
| CC7.1 | Vulnerability Monitoring | Detect configuration changes introducing vulnerabilities; identify susceptibility to new vulnerabilities | Scan, Register, Deploy | 11, 14, 15, 17, 20, 26, 35, 57 |
| CC7.2 | Anomaly Detection | Detect anomalies indicative of malicious acts or errors | Deploy, Retire | 31–33, 47, 57 |
| CC7.3 | Security Event Evaluation | Evaluate identified events for potential failure to meet objectives | Register, Deploy | 17, 27, 35, 58 |
| CC7.4 | Incident Response | Respond to incidents: contain, eradicate, recover, communicate | Register, Deploy | 15, 26, 35, 38 |
| CC8.1 | Change Lifecycle | Authorise, design, test, approve, implement, and document all system changes | All | 1–6, 8, 10, 13, 24, 25, 30, 37, 39, 42, 50, 54 |

---

## 4. ISO/IEC 27001:2022 Annex A Controls

### 4.1 Overview

ISO/IEC 27001:2022 requires organisations to implement an Information Security Management System (ISMS). Annex A provides **93 controls** grouped into four themes: **Organisational** (A.5), **People** (A.6), **Physical** (A.7), and **Technological** (A.8). Organisations select controls based on their risk assessment and document their applicability in a Statement of Applicability (SoA). The controls below are those directly relevant to machine image lifecycle management.

> **Note:** ISO 27001:2022 renumbered controls from the 2013 version. Where the 2013 numbering (e.g., A.12.1.2) is still commonly referenced, we include both.

```mermaid
flowchart TD
    ISO["ISO/IEC 27001:2022 ISMS"]
    ISO --> OC["Organisational Controls<br/>(A.5.x)"]
    ISO --> TC["Technological Controls<br/>(A.8.x)"]

    OC --> A59["A.5.9 — Asset Inventory"]
    OC --> A523["A.5.23 — Cloud Services"]
    OC --> A537["A.5.37 — Operating Procedures"]

    TC --> A88["A.8.8 — Vulnerability Management"]
    TC --> A89["A.8.9 — Configuration Management"]
    TC --> A819["A.8.19 — Software Installation"]
    TC --> A825["A.8.25 — Secure Dev Lifecycle"]
    TC --> A831["A.8.31 — Environment Separation"]
    TC --> A832["A.8.32 — Change Management"]

    style ISO fill:#1B2A4A,color:#fff
    style OC fill:#2E75B6,color:#fff
    style TC fill:#2E75B6,color:#fff
```

---

### 4.2 Organisational Controls (A.5)

#### 4.2.1 A.5.9 — Inventory of Information and Associated Assets

**Control requirement:** An inventory of information and other associated assets, including owners, shall be identified and maintained.

Every AMI is an information asset. The metadata registry serves as the authoritative inventory, recording every AMI's identity, version, owner (team/service), build date, current lifecycle state, and the accounts/regions where it is deployed. Without this registry, the organisation cannot demonstrate it knows what assets exist in its estate — a fundamental 27001 requirement.

**Appendix A Questions:** 21, 22, 24, 27, 29, 40

#### 4.2.2 A.5.23 — Information Security for Cloud Services

**Control requirement:** Processes for acquisition, use, management, and exit from cloud services shall be established in accordance with the organisation's information security requirements.

AMIs are cloud-native artefacts. This control requires that the organisation governs how cloud compute resources are provisioned, which includes ensuring that only approved, hardened images are used. The hub-and-spoke model (dedicated build accounts producing images for spoke accounts) directly implements this control by separating cloud service management from cloud service consumption.

**Appendix A Questions:** 1, 5, 31, 32, 39, 53

#### 4.2.3 A.5.37 — Documented Operating Procedures

**Control requirement:** Operating procedures for information processing facilities shall be documented and made available to personnel who need them.

The AMI pipeline codifies operating procedures as infrastructure-as-code (Packer templates, Temporal workflows, quality gate configurations). Because the pipeline *is* the procedure, and the pipeline is versioned in Git, the organisation can demonstrate at any point what the documented procedure was and prove it was followed (because the pipeline enforces it automatically).

**Appendix A Questions:** 3, 4, 6, 9, 54

---

### 4.3 Technological Controls (A.8)

#### 4.3.1 A.8.8 — Management of Technical Vulnerabilities

**Control requirement:** Information about technical vulnerabilities of information systems in use shall be obtained in a timely fashion, the organisation's exposure to such vulnerabilities shall be evaluated, and appropriate measures shall be taken.

This is the **single most important ISO 27001 control for the AMI pipeline**. It requires three things: knowing what vulnerabilities exist (SBOM + scan), evaluating exposure (which AMIs are affected and where are they running), and taking action (patching, redeploying, or retiring). The datalake enables all three by providing continuous vulnerability state across the entire fleet, historically and in real time.

ISO 27001:2022 Annex A 8.8 also requires that organisations maintain an audit trail of vulnerability management activities and periodically review the effectiveness of their vulnerability management process. The datalake's immutable records and the pipeline's MTTR metrics directly satisfy this.

> **2013 mapping:** This control supersedes A.12.6.1 (Management of Technical Vulnerabilities) and A.18.2.3 (Technical Compliance Review).

**Appendix A Questions:** 2, 11, 14, 15, 16, 17, 20, 26, 35, 48, 58

#### 4.3.2 A.8.9 — Configuration Management

**Control requirement:** Configurations, including security configurations, of hardware, software, services, and networks shall be established, documented, implemented, monitored, and reviewed.

This is a **new control introduced in the 2022 revision**. AMIs are, by definition, configuration artefacts — they encode the complete configuration state of a compute node. The pipeline's build stage (Packer templates + CIS hardening), scan stage (CIS benchmark validation), and register stage (configuration metadata storage) collectively implement this control. The datalake enables historical configuration state queries, proving that configurations were monitored and reviewed over time.

**Appendix A Questions:** 1, 4, 12, 21, 24, 33, 59

#### 4.3.3 A.8.19 — Installation of Software on Operational Systems

**Control requirement:** Procedures and measures shall be implemented to securely manage software installation on operational systems.

This control requires that only authorised, tested software reaches production systems. The AMI pipeline enforces this through its quality gates: images must pass vulnerability scanning and CIS benchmark checks before they are approved for production. The registry ensures only approved images can be consumed by spoke accounts. The SBOM provides evidence of exactly what software is installed on each operational system.

**Appendix A Questions:** 1, 2, 5, 13, 22, 31, 32

#### 4.3.4 A.8.25 — Secure Development Lifecycle

**Control requirement:** Rules for the secure development of software and systems shall be established and applied.

While traditionally associated with application code, this control also applies to infrastructure artefacts like AMIs. The pipeline implements a secure development lifecycle for images: version-controlled templates (Packer), automated security testing (scan stage), gated promotion (quality gates), and controlled deployment. The pipeline itself is managed as code with reviewed pull requests, satisfying the requirement for rules governing the development process.

**Appendix A Questions:** 3, 4, 8, 9, 39, 54

#### 4.3.5 A.8.31 — Separation of Development, Test, and Production

**Control requirement:** Development, testing, and operational environments shall be separated to reduce the risks of unauthorised access or changes to the operational environment.

The pipeline's hub-and-spoke architecture enforces this separation. AMIs are built in dedicated build accounts (development), scanned and tested before promotion (testing), and deployed to production accounts only after passing quality gates (operations). Spoke accounts cannot build images, only consume approved ones, enforcing a hard separation between environments.

> **2013 mapping:** Previously A.12.1.4.

**Appendix A Questions:** 9, 34, 39, 53

#### 4.3.6 A.8.32 — Change Management

**Control requirement:** Changes to information processing facilities and information systems shall be subject to change management procedures.

This control (which maps to the former A.12.1.2) requires formal change management for all system changes. The AMI pipeline *is itself* a change management system for infrastructure. Every image change is authorised (build initiation), tested (scan stage), approved (promotion), implemented (deployment), and documented (metadata registry). The datalake provides the audit evidence that this process was followed consistently.

> **2013 mapping:** Previously A.12.1.2.

**Appendix A Questions:** 3, 6, 10, 25, 30, 34, 37, 42, 50

---

### 4.4 ISO 27001 Control-to-Question Summary

| Control | Name | What It Requires (Summary) | Pipeline Stage | Q#s |
|---|---|---|---|---|
| A.5.9 | Asset Inventory | Maintain inventory of information assets with owners | Register | 21, 22, 24, 27, 29, 40 |
| A.5.23 | Cloud Services | Govern acquisition, use, and management of cloud services | Build, Deploy | 1, 5, 31, 32, 39, 53 |
| A.5.37 | Operating Procedures | Document and make available operating procedures for information processing | Build, Register | 3, 4, 6, 9, 54 |
| A.8.8 | Vulnerability Mgmt | Obtain vuln info, evaluate exposure, take appropriate measures; maintain audit trail | Scan, Register, Deploy | 2, 11, 14–17, 20, 26, 35, 48, 58 |
| A.8.9 | Configuration Mgmt | Establish, document, monitor, and review configurations | Build, Scan, Register | 1, 4, 12, 21, 24, 33, 59 |
| A.8.19 | Software Installation | Securely manage software installation on operational systems | Scan, Register, Deploy | 1, 2, 5, 13, 22, 31, 32 |
| A.8.25 | Secure Dev Lifecycle | Establish and apply rules for secure development of software and systems | Build, Scan | 3, 4, 8, 9, 39, 54 |
| A.8.31 | Env Separation | Separate development, testing, and operational environments | Build, Deploy | 9, 34, 39, 53 |
| A.8.32 | Change Management | Subject changes to information systems to change management procedures | All | 3, 6, 10, 25, 30, 34, 37, 42, 50 |

---

## 5. Cyber Essentials (v3.2)

### 5.1 Overview

Cyber Essentials is a UK government-backed scheme administered by IASME on behalf of the NCSC. It defines five technical control themes: **Firewalls and Internet Gateways**, **Secure Configuration**, **Security Update Management**, **User Access Control**, and **Malware Protection**. The current requirements document is v3.2 (Willow question set, effective April 2025).

Unlike SOX, SOC 2, and ISO 27001, Cyber Essentials is **prescriptive**. It specifies concrete technical requirements (e.g., patch within 14 days) rather than principles-based objectives. This makes the mapping to pipeline evidence more direct: either the pipeline can prove compliance with the specific requirement, or it cannot.

```mermaid
flowchart TD
    CE["Cyber Essentials v3.2"]
    CE --> SC["Secure<br/>Configuration"]
    CE --> SUM["Security Update<br/>Management"]
    CE --> UAC["User Access<br/>Control"]
    CE --> MP["Malware<br/>Protection"]
    
    SC --> SC_R["Remove unnecessary services<br/>Change defaults<br/>Harden to CIS baseline"]
    SUM --> SUM_R["Patch critical/high vulns<br/>within 14 days<br/>Remove EOL software"]
    UAC --> UAC_R["Least privilege<br/>Authorised users only<br/>MFA on remote access"]
    MP --> MP_R["Anti-malware active<br/>or application whitelisting<br/>in place"]

    SUM_R --> FAIL["⚠ Single critical vuln<br/>beyond 14 days =<br/>immediate certification failure"]

    style CE fill:#1B2A4A,color:#fff
    style FAIL fill:#C0392B,color:#fff
```

---

### 5.2 Secure Configuration

#### 5.2.1 Requirements

**CE Requirement:** Computers and network devices must be configured to reduce vulnerabilities and provide only the services required to fulfil their role. Default passwords must be changed. Unnecessary user accounts must be removed or disabled.

AMIs are the configuration baseline for every compute node in the fleet. The pipeline's build stage applies CIS benchmark hardening, removes unnecessary services and accounts, and enforces secure defaults. The scan stage validates this hardening before promotion. The SBOM and scan results together prove that each AMI meets the Cyber Essentials secure configuration requirements at the time it entered production.

**Pipeline evidence:** CIS benchmark compliance scores per AMI. Hardening configuration applied during build (Packer template). Scan results confirming no default credentials, no unnecessary services.

**Appendix A Questions:** 1, 5, 7, 12, 13, 59, 60

---

### 5.3 Security Update Management (Patch Management)

#### 5.3.1 Requirements

**CE Requirement:** All software must be kept up to date. Vulnerability fixes for issues rated critical or high risk (or CVSS v3 score of 7+) must be applied **within 14 days of release**. Software that has reached end of life must be removed from devices or removed from scope.

This is the most demanding Cyber Essentials requirement for AMI management and the one **most likely to fail** without the pipeline and datalake. The 14-day patching window requires the organisation to:

1. Know when a critical CVE is published (scan stage with up-to-date vulnerability databases)
2. Know which AMIs and instances are affected (datalake cross-referencing SBOMs with CVE feeds)
3. Build a patched AMI (build stage)
4. Validate the patch (scan stage)
5. Deploy it fleet-wide (deploy stage)

All within 14 days.

```mermaid
flowchart LR
    CVE["CVE Published<br/>Day 0"] --> Detect["Detected via<br/>Scan Feed<br/>Day 0-1"]
    Detect --> Assess["Impact Assessment<br/>via Datalake<br/>Day 1-2"]
    Assess --> Patch["Patched AMI<br/>Built & Scanned<br/>Day 2-5"]
    Patch --> Deploy["Fleet-wide<br/>Deployment<br/>Day 5-10"]
    Deploy --> Verify["Verification &<br/>Evidence Capture<br/>Day 10-14"]

    CVE -.-> Deadline["14-Day<br/>Deadline"]
    Verify -.-> Deadline

    style CVE fill:#C0392B,color:#fff
    style Deadline fill:#C0392B,color:#fff
    style Verify fill:#27AE60,color:#fff
```

Without the datalake providing timestamped evidence of CVE publication date, scan date, patch date, and deployment date, the organisation cannot demonstrate compliance with the 14-day window. This is the **single control most likely to cause certification failure**.

The end-of-life requirement is addressed by the retire stage, which tracks AMI EOL dates and prevents new launches on deprecated images.

**Pipeline evidence:** Timestamped CVE-to-patch-to-deploy records proving sub-14-day remediation. MTTR metrics. EOL tracking with automated deprecation enforcement. Fleet freshness metrics.

**Appendix A Questions:** 8, 11, 14, 15, 17, 20, 26, 35, 41, 44, 47, 48, 60

---

### 5.4 User Access Control

#### 5.4.1 Requirements

**CE Requirement:** User accounts must be assigned to authorised individuals only and provide the minimum level of access required. Administrative accounts must be used only for administrative activities. All accounts must authenticate users before granting access.

The pipeline enforces this through its RBAC model: build operators can initiate builds but cannot approve promotions, deployment roles are scoped per-account, and the datalake audit trail records which identity performed every action. Service accounts are scoped to least privilege per pipeline stage.

**Pipeline evidence:** RBAC configuration for pipeline roles. Audit trail showing identity-per-action. Service account permission scopes. Periodic access review records.

**Appendix A Questions:** 7, 10, 34, 52, 55

---

### 5.5 Malware Protection

#### 5.5.1 Requirements

**CE Requirement:** Malware protection must be active and kept up to date on all devices in scope. Alternatively, organisations may restrict execution to approved software lists (application whitelisting).

The AMI pipeline takes the whitelisting approach: the SBOM defines exactly what software is present on each image, and the quality gate enforces that only known, scanned packages are permitted. The scan stage checks for known malware signatures and unauthorised packages. Because the AMI is immutable once built, malware cannot be introduced post-build (any runtime compromise is a separate detection concern, but the baseline image integrity is guaranteed).

**Pipeline evidence:** SBOMs as effective software whitelists. Scan results showing no malware or unauthorised packages. Immutable image attestation.

**Appendix A Questions:** 2, 5, 11, 13, 16, 18

---

### 5.6 Cyber Essentials Control-to-Question Summary

| CE Control Theme | Specific Requirement | Pipeline Stage | Q#s |
|---|---|---|---|
| Secure Configuration | Remove unnecessary services, change defaults, harden to baseline | Build, Scan | 1, 5, 7, 12, 13, 59, 60 |
| Security Update Mgmt | Patch critical/high vulns within 14 days; remove EOL software | All | 8, 11, 14, 15, 17, 20, 26, 35, 41, 44, 47, 48, 60 |
| User Access Control | Least privilege, authorised users only, MFA on remote access | Build, Deploy | 7, 10, 34, 52, 55 |
| Malware Protection | Anti-malware active or application whitelisting in place | Build, Scan | 2, 5, 11, 13, 16, 18 |

---

## 6. Cross-Framework Control Alignment

### 6.1 Why This Matters

Organisations subject to multiple frameworks can satisfy overlapping requirements with the same evidence. The AMI pipeline's datalake serves as a **shared evidence repository** across all four frameworks. The table below identifies the key areas of overlap, showing where a single pipeline capability satisfies controls across multiple frameworks simultaneously.

```mermaid
flowchart TD
    subgraph Pipeline["Pipeline Capability"]
        P1["Immutable build provenance"]
        P2["SBOM generation"]
        P3["Automated vuln scanning"]
        P4["Historical state queries"]
        P5["Segregation of duties"]
        P6["Fleet attestation"]
        P7["EOL enforcement"]
        P8["Append-only audit trail"]
    end

    subgraph Frameworks["Frameworks Satisfied"]
        SOX["SOX ITGC"]
        SOC["SOC 2 TSC"]
        ISO["ISO 27001"]
        CE["Cyber Essentials"]
    end

    P1 --> SOX & SOC & ISO & CE
    P2 --> SOX & SOC & ISO & CE
    P3 --> SOC & ISO & CE
    P4 --> SOX & SOC & ISO & CE
    P5 --> SOX & SOC & ISO & CE
    P6 --> SOX & SOC & ISO & CE
    P7 --> SOC & ISO & CE
    P8 --> SOX & SOC & ISO

    style SOX fill:#1B2A4A,color:#fff
    style SOC fill:#2E75B6,color:#fff
    style ISO fill:#27AE60,color:#fff
    style CE fill:#E67E22,color:#fff
```

### 6.2 Alignment Matrix

| Capability | SOX ITGC | SOC 2 TSC | ISO 27001 | Cyber Essentials | Q#s |
|---|---|---|---|---|---|
| Immutable build provenance (who, what, when, why) | Change Mgmt | CC8.1 | A.8.32, A.5.37 | Secure Config | 3, 4, 6, 10 |
| SBOM generation and retention | Program Dev | CC6.8 | A.8.19, A.5.9 | Malware Protection | 2, 5 |
| Automated vulnerability scanning with quality gates | Computer Ops | CC7.1, CC6.8 | A.8.8 | Security Updates | 11–13, 16 |
| Historical vulnerability state queries | Computer Ops | CC7.1, CC7.3 | A.8.8 | Security Updates | 14, 15, 17, 49 |
| Segregation of duties (build vs. approve vs. deploy) | Access to Programs | CC6.1 | A.8.31 | User Access | 34, 52 |
| Fleet-wide compliance attestation | Computer Ops | CC7.2, CC8.1 | A.8.9, A.5.9 | All themes | 33, 40, 47, 58 |
| Automated EOL enforcement | Computer Ops | CC7.1 | A.8.8, A.8.19 | Security Updates | 41, 44, 48 |
| Append-only audit trail | All domains | CC8.1 | A.8.32, A.5.37 | N/A (implicit) | 6, 18, 23, 30, 51 |
| 14-day patch remediation tracking | Change Mgmt | CC7.1, CC7.4 | A.8.8 | Security Updates | 8, 15, 35, 60 |
| Point-in-time fleet state reconstruction | All domains | CC7.1, CC8.1 | A.8.8, A.8.9 | All themes | 17, 49, 58 |

---

## 7. Specific Audit Failure Scenarios Without the Pipeline

This section describes concrete scenarios where the absence of the AMI pipeline and datalake leads to control failures during audits or assessments. These are not hypothetical — they are representative of real findings observed during SOX audits, SOC 2 examinations, ISO 27001 certification audits, and Cyber Essentials assessments.

### 7.1 SOX: Material Weakness — Undocumented Infrastructure Changes

**Scenario:** The external auditor asks for a list of all changes to production infrastructure during the audit period (typically 12 months). The IT team can produce change tickets for application deployments but cannot account for the 47 AMI updates that occurred. Some AMIs were built ad-hoc by engineers, some were auto-selected by Karpenter from AWS's latest available images, and there is no record of who approved them or what testing they underwent.

**Finding:** Material weakness in IT General Controls — Program Change Management. The auditor concludes that changes to production infrastructure are not consistently authorised, tested, or documented, and therefore the reliability of the IT environment supporting financial reporting cannot be assured.

**Controls failed:** SOX ITGC Change Management (all sub-controls).

---

### 7.2 SOC 2: Qualified Opinion — No Vulnerability Monitoring Evidence

**Scenario:** During a Type II examination, the auditor requests evidence that the organisation monitored for and responded to vulnerabilities throughout the 12-month examination period. The IT team can show current scan results but cannot demonstrate what the vulnerability state was 6 months ago, what the average remediation time was, or whether any critical CVEs were present in production without documented risk acceptance.

**Finding:** Exception noted for CC7.1 (vulnerability monitoring). If pervasive, this may result in a qualified opinion, meaning the auditor cannot confirm that the control operated effectively throughout the examination period.

**Controls failed:** SOC 2 CC7.1, CC7.3. Potentially CC8.1 if change records are also incomplete.

---

### 7.3 ISO 27001: Major Non-Conformity — No Asset Inventory for Cloud Images

**Scenario:** During a Stage 2 certification audit, the auditor asks the organisation to demonstrate its information asset inventory. The organisation has a CMDB for servers and applications but cannot account for the 200+ AMI versions that have been built over the past year, who owns them, which are still in use, or which have known vulnerabilities.

**Finding:** Major non-conformity against A.5.9 (Inventory of Information and Associated Assets). A single major non-conformity prevents certification until resolved and re-audited.

**Controls failed:** ISO 27001 A.5.9, A.8.9. Likely also A.8.8 if vulnerability management for these assets cannot be demonstrated.

---

### 7.4 Cyber Essentials: Certification Failure — 14-Day Patch Window Breach

**Scenario:** A Cyber Essentials Plus assessor runs a vulnerability scan against the organisation's production fleet and discovers instances running an AMI that contains a critical vulnerability (CVSS 9.8) with a patch available for 30+ days. The organisation cannot demonstrate when they became aware of the vulnerability, what remediation steps were taken, or why the 14-day window was exceeded.

**Finding:** Immediate certification failure under Section 5 (Security Update Management). A single critical vulnerability beyond the 14-day window is sufficient to fail the assessment.

**Controls failed:** Cyber Essentials Security Update Management. Likely also Secure Configuration if the underlying image was not hardened to baseline.

---

## 8. Evidence Retention Requirements

Different frameworks impose different retention requirements for the evidence the pipeline produces. The datalake must be configured to retain data for the longest applicable period.

| Framework | Minimum Retention | Notes |
|---|---|---|
| **SOX** | **7 years** | SOX Section 802 requires retention of audit work papers and records relevant to financial reporting for at least 7 years. AMI build logs, scan results, and deployment records that support ITGC evidence fall within this requirement. |
| **SOC 2 Type II** | 12–18 months | The examination period is typically 6–12 months. Evidence must be retained for the examination period plus a reasonable buffer for auditor review. In practice, 18 months covers the audit cycle. |
| **ISO 27001** | 3+ years (certification cycle) | ISO 27001 certifications run in 3-year cycles with annual surveillance audits. Evidence of control effectiveness must be available for the current cycle. Many organisations retain for 5+ years. |
| **Cyber Essentials** | 12 months (certification period) | Cyber Essentials certifications are valid for 12 months. Evidence of compliance at the time of assessment must be available. However, if also subject to other frameworks, the longer retention period applies. |

**Recommendation:** Configure the datalake for **7-year retention** to satisfy the most demanding requirement (SOX Section 802). Use tiered storage (hot tier for recent 18 months, warm/cold tier for historical data) to manage costs while maintaining queryability.

```mermaid
flowchart LR
    subgraph Hot["Hot Tier — PostgreSQL"]
        H1["Recent 18 months"]
        H2["Low-latency queries"]
        H3["SOC 2 audit window"]
    end

    subgraph Warm["Warm Tier — S3 Parquet"]
        W1["18 months – 3 years"]
        W2["Trino-queryable"]
        W3["ISO 27001 cycle"]
    end

    subgraph Cold["Cold Tier — S3 Glacier"]
        C1["3 – 7 years"]
        C2["Restorable on demand"]
        C3["SOX retention"]
    end

    Hot --> Warm --> Cold

    style Hot fill:#27AE60,color:#fff
    style Warm fill:#E67E22,color:#fff
    style Cold fill:#2E75B6,color:#fff
```
