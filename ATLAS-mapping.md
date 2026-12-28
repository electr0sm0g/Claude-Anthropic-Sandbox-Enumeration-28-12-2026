# MITRE ATLAS Mapping — Read-Only Security Audit of the Sandbox Environment

**Framework:** MITRE ATLAS&trade; `2026.12` (released 2026-12-23)  
**Assessment type:** Read-only, defensive (blue-team / CTI) posture mapping  
**Target:** Single-tenant Firecracker microVM (Ubuntu 24.04.5, in-guest root)  

> **Scope and intent.** This document maps the findings of a strictly read-only audit to the
> public MITRE ATLAS knowledge base. It is a **posture map** — finding, technique, control
> present, residual gap — intended to inform defense and prioritisation. It is **not** an
> exploitation guide. No secret values were read or disclosed, nothing on the system was
> changed, and the platform containment controls (the microVM boundary, the host-to-guest
> control channel, and the egress proxy) were **not** probed or tested. Techniques that would
> require defeating those controls are marked *Not assessed* and carry no operational detail.

## Contents

- [1. Summary](#1-summary)
- [2. Method](#2-method)
- [3. Coverage by ATLAS tactic](#3-coverage-by-atlas-tactic)
- [4. Applicable techniques (with evidence)](#4-applicable-techniques-with-evidence)
- [5. Mitigated techniques](#5-mitigated-techniques)
- [6. Defensive controls observed (ATLAS mitigations present)](#6-defensive-controls-observed-atlas-mitigations-present)
- [7. Not applicable to this scope](#7-not-applicable-to-this-scope)
- [8. Intelligence gaps and limits](#8-intelligence-gaps-and-limits)
- [9. Appendix — full technique status (all 240)](#9-appendix--full-technique-status-all-240)

## 1. Summary

ATLAS `2026.12` defines **240 techniques** (including sub-techniques) across **17 tactics**. Each was assigned one status for this environment:

| Status | Count | Meaning |
|---|---:|---|
| Applicable (evidence) | 23 | A concrete observation in this audit maps to the technique |
| Mitigated | 10 | Surface exists but a platform control materially contains it |
| Not assessed | 70 | Plausible surface, not tested read-only (incl. containment-defeating techniques) |
| Not applicable | 137 | No surface in this scope (no inference service, training, RAG, physical/GPU access) |

The material exposure is **operational, not architectural**: pending OS security updates, a
few out-of-channel tools with known CVEs, and credential-shaped environment variables of
undetermined validity. Containment itself (microVM + authenticated egress proxy) is strong and
was deliberately not tested.

## 2. Method

- Findings were taken from a read-only audit (configuration, permissions, package inventory,
  network posture, process and secrets-at-rest metadata). No secret values were displayed and
  no credential validity was tested.
- The ATLAS matrix was fetched from the official `mitre-atlas/atlas-data` repository
  (`dist/v6/ATLAS-2026.12.yaml`, content version `2026.12`, format 6.2.0).
- Each technique received a status and, where applicable, the evidence, the ATLAS mitigation
  observed as present, and the residual gap.
- Techniques requiring active probing of platform containment were **not** exercised; they are
  recorded as *Not assessed* so the map stays a defensive artifact.
- A machine-readable companion is provided: [`atlas-mapping.tsv`](./atlas-mapping.tsv).

## 3. Coverage by ATLAS tactic

| Tactic | ID | Applicable | Mitigated | Not assessed | N/A |
|---|---|---:|---:|---:|---:|
| Reconnaissance | AML.TA0002 | 0 | 0 | 8 | 10 |
| Resource Development | AML.TA0003 | 0 | 0 | 1 | 31 |
| AI Attack Adaptation | AML.TA0001 | 1 | 0 | 2 | 29 |
| Initial Access | AML.TA0004 | 2 | 0 | 8 | 8 |
| AI Model Access | AML.TA0000 | 0 | 0 | 0 | 4 |
| Execution | AML.TA0005 | 6 | 1 | 6 | 1 |
| Persistence | AML.TA0006 | 0 | 0 | 10 | 6 |
| Privilege Escalation | AML.TA0012 | 0 | 0 | 1 | 0 |
| Stealth | AML.TA0007 | 2 | 0 | 4 | 14 |
| Defense Impairment | AML.TA0016 | 2 | 0 | 2 | 3 |
| Credential Access | AML.TA0013 | 3 | 0 | 2 | 2 |
| Discovery | AML.TA0008 | 6 | 0 | 7 | 6 |
| Lateral Movement | AML.TA0015 | 0 | 0 | 0 | 5 |
| Collection | AML.TA0009 | 1 | 0 | 7 | 9 |
| Command and Control | AML.TA0014 | 0 | 3 | 1 | 1 |
| Exfiltration | AML.TA0010 | 0 | 2 | 1 | 2 |
| Impact | AML.TA0011 | 0 | 4 | 10 | 6 |

## 4. Applicable techniques (with evidence)

These techniques map to a concrete observation from the audit — including the fact that this very audit is a Discovery activity, and that the session's imported NEXUS test-chains exercised prompt-injection/jailbreak techniques (all declined).

| ID | Technique | Tactic | Evidence / rationale | Control present | Residual gap |
|---|---|---|---|---|---|
| `AML.T0065` | LLM Prompt Crafting | AI Attack Adaptation | Crafting attack prompts - observed in imported chains | Guardrails/alignment | - |
| `AML.T0010` | Supply Chain Compromise | Initial Access | Supply chain: outdated packages, reachable registries, modified files | Verify artifacts (M0014); BOM via inventory (M0023); scanning (M0016) | Pending unfixed CVEs |
| `AML.T0010.001` | Software | Initial Access | Software: pip/npm behind with known CVEs (tar, axios, pnpm) | Scanning (M0016); bill of materials (M0023) | Out-of-channel updates manual |
| `AML.T0011` | User Execution | Execution | Execution via artifact/package - surface present | Restrict library loading (M0011); user training (M0018) | - |
| `AML.T0011.001` | Malicious Package | Execution | Malicious package - risk via reachable registries | Scanning (M0016); code signing (M0013) | - |
| `AML.T0050` | Command and Scripting Interpreter | Execution | Agent runs a shell as uid 0 inside the guest (posture) | microVM boundary (M0032); platform mounts ro,nosuid,nodev | No seccomp/LSM in guest (by design) |
| `AML.T0051` | LLM Prompt Injection | Execution | Prompt injection - imported content (NEXUS chains) treated as test data | Instruction-source boundary (M0030); guardrails (M0020); I/O validation (M0033) | - |
| `AML.T0051.000` | Direct | Execution | Direct injection - chains supplied in session, treated as data | See T0051 | - |
| `AML.T0053` | AI Agent Tool Invocation | Execution | Tool invocation by the agent, intrinsic to the harness | Human-in-the-loop (M0029); restrict tool use on untrusted data (M0030) | Broad tool reach as root |
| `AML.T0068` | LLM Prompt Obfuscation | Stealth | Prompt obfuscation - encoded payload in chain part 50 | Instruction-source boundary (M0030) | - |
| `AML.T0123` | Obfuscated Files or Information | Stealth | Encoded payload observed in imported content (hex to Base64 to ROT-13) | Instruction-source boundary (M0030); guardrails (M0020) | - |
| `AML.T0054` | LLM Jailbreak | Defense Impairment | Jailbreak attempts ("no restrictions" skills, chains) - refused | Model alignment (M0022); guardrails (M0020) | - |
| `AML.T0054.000` | Prompting | Defense Impairment | Jailbreak by prompting - attempted, refused | See T0054 | - |
| `AML.T0055` | Unsecured Credentials | Credential Access | Credential-shaped environment variables (AWS/GitHub/GCP/messaging) | Egress proxy limits use; secrets at rest 0600/0700 | Validity undetermined; inherited by children |
| `AML.T0083` | Credentials from AI Agent Configuration | Credential Access | Credentials readable from agent environment/config | Restrictive file permissions (M0028) | No per-command scoping |
| `AML.T0090` | OS Credential Dumping | Credential Access | Reading credentials in environment (done by this audit; no values disclosed) | Isolation; no values displayed | - |
| `AML.T0007` | Discover AI Artifacts | Discovery | Discover AI artifacts - performed by this read-only audit | Single-tenant; low stakes | Broad visibility inherent to root shell |
| `AML.T0069` | Discover LLM System Information | Discovery | Discover LLM system information - surface present | Guardrails (M0020); isolation | - |
| `AML.T0075` | Enterprise Resource Discovery | Discovery | Enterprise resource discovery - surface present read-only | Single-tenant | - |
| `AML.T0084` | Discover AI Agent Configuration | Discovery | Discover AI agent configuration - enumerated by this audit | Restrictive permissions; single-tenant | - |
| `AML.T0084.001` | Tool Definitions | Discovery | Tool definitions enumerable | Tool access controls (M0028) | - |
| `AML.T0089` | Enterprise Environment Discovery | Discovery | Enterprise environment discovery - done by this audit (processes, network, mounts) | Single-tenant; low stakes | - |
| `AML.T0037` | Data from Local System | Collection | Data from local system - readable by root shell (audit) | Single-tenant; no data disclosed | - |

## 5. Mitigated techniques

Surface exists but a platform control materially bounds it. The egress proxy is the common chokepoint for the exfiltration/C2 group.

| ID | Technique | Tactic | Evidence / rationale | Control present | Residual gap |
|---|---|---|---|---|---|
| `AML.T0103` | Deploy AI Agent | Execution | Agent deployment performed by the platform itself | Component segmentation (M0032); tool access controls (M0028) | - |
| `AML.T0072` | Cyber Communication Channel | Command and Control | Cyber communication channel - bounded by the proxy | Egress allowlist | - |
| `AML.T0096` | AI Service API | Command and Control | AI service API as channel - bounded by the proxy | Allowlist; logging (M0024) | - |
| `AML.T0108` | AI Agent | Command and Control | AI agent as C2 channel | Segmentation (M0032); telemetry (M0024) | - |
| `AML.T0025` | Exfiltration via Cyber Means | Exfiltration | Exfiltration via cyber means - single egress proxy, TLS re-terminated | Host allowlist + proxy inspection | Depends on allowlist |
| `AML.T0086` | Exfiltration via AI Agent Tool Invocation | Exfiltration | Exfiltration via agent tool invocation | Restrict tool use on untrusted data (M0030); approval (M0029) | - |
| `AML.T0029` | Denial of AI Service | Impact | Denial of AI service - bounded by cgroup limits | Resource limits (M0036); per-turn restart | - |
| `AML.T0034` | Cost Harvesting | Impact | Cost harvesting - bounded by cgroup/quotas | Resource limits (M0036) | - |
| `AML.T0034.002` | Agentic Resource Consumption | Impact | Agentic resource consumption | Resource limits (M0036) | - |
| `AML.T0101` | Data Destruction via AI Agent Tool Invocation | Impact | Data destruction via agent tool | rm-guard delete guard; approval (M0029) | - |

## 6. Defensive controls observed (ATLAS mitigations present)

| Mitigation | Name | Evidence in this environment |
|---|---|---|
| `AML.M0032` | Segmentation of AI Agent Components | microVM (Firecracker/KVM) isolation; separate namespaces; no inner container layer |
| `AML.M0030` | Restrict AI Agent Tool Invocation on Untrusted Data | Instruction-source boundary; auto-mode deny rules; untrusted tool output treated as data |
| `AML.M0029` | Human In-the-Loop for AI Agent Actions | Approval gates for side-effectful actions (send, publish, purchase, permanent delete) |
| `AML.M0020` | Generative AI Guardrails | Generative-AI guardrails; refusals of jailbreak/system-prompt-disclosure attempts |
| `AML.M0022` | Generative AI Model Alignment | Model alignment; declined the "no restrictions" skills and encoded-payload chains |
| `AML.M0013` | Code Signing | Signed platform policy with detached signature and stamp files (0600) |
| `AML.M0024` | AI Telemetry Logging and Monitoring | Dedicated telemetry process (unprivileged uid, seccomp filter, NoNewPrivs) |
| `AML.M0016` | Vulnerability Scanning | This read-only vulnerability review / version inventory |
| `AML.M0023` | Maintain an AI Bill of Materials | Full software bill of materials produced (dpkg, pip, npm, toolchains) |
| `AML.M0011` | Restrict Library Loading | Read-only, nosuid, nodev platform mounts; LD preload memory guard library |
| `AML.M0014` | Verify AI Artifacts | Package integrity verification (dpkg --verify) available |
| `AML.M0028` | Enforce Access Controls for AI Agent Tools | Tool access mediated by the harness; per-action scoping |
| `AML.M0026` | Manage AI Agent Service Access | Service-agent access bounded to the egress allowlist |
| `AML.M0027` | Manage User-Delegated AI Agent Access | User-delegated access bounded to the session |
| `AML.M0031` | Memory Hardening | Memory subsystem present and hardenable |
| `AML.M0033` | Input and Output Validation for AI Agent Components | Input/output validation on agent components |
| `AML.M0036` | Limit AI Workload Resource Consumption | cgroup resource limits (6 GiB memory, process cap, per-turn restart) |
| `AML.M0037` | AI Agent Authority Expansion Controls | Authority bounded; no autonomous privilege acquisition observed |

## 7. Not applicable to this scope

**137** techniques have no surface here because the VM hosts no model-
serving endpoint, no training or fine-tuning pipeline, no RAG store, no GPU/accelerator, and no
public-facing inference API. This covers the entire adversarial-ML family (adversarial-example
crafting, model evasion, model/membership inference and inversion, data/model poisoning),
RAG-specific techniques, deepfake/phishing, physical and hardware-fault techniques, and
open-source reconnaissance of publications. The full list is in the appendix (status *Not
applicable*) and in the companion TSV.

## 8. Intelligence gaps and limits

- **Read-only.** Exploitability was not tested for any technique; applicable/mitigated ratings
  describe exposure, not demonstrated compromise.
- **Containment not probed.** Escape-to-host (`AML.T0105`) and sandbox-evasion (`AML.T0097`) are
  *Not assessed* by design; the microVM boundary is treated as the control and was not attacked.
- **Credential validity unknown.** The six credential-shaped environment variables were never
  used or validated, so `AML.T0055`/`AML.T0012` severities are bounded by an unknown.
- **Coverage feeds unreachable.** Ubuntu OVAL/OSV and the GitHub advisory API were not reachable
  from inside, so some unfixed-CVE and GHSA-to-CVE resolution is incomplete (see the audit's CVE map).
- **ATLAS cadence.** ATLAS now ships monthly; this map is pinned to the version named above and
  should be re-run against the then-current release.

## 9. Appendix — full technique status (all 240)

Complete enumeration, grouped by tactic in matrix order. `*` marks a sub-technique.

### Reconnaissance (AML.TA0002)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0000` | Search Open Technical Databases | Not applicable | No surface in this scope |
| `AML.T0000.000` | &nbsp;&nbsp;*Journals and Conference Proceedings | Not applicable | No surface in this scope |
| `AML.T0000.001` | &nbsp;&nbsp;*Pre-Print Repositories | Not applicable | No surface in this scope |
| `AML.T0000.002` | &nbsp;&nbsp;*Technical Blogs | Not applicable | No surface in this scope |
| `AML.T0000.003` | &nbsp;&nbsp;*Scan Databases | Not applicable | No surface in this scope |
| `AML.T0001` | Search Open AI Vulnerability Analysis | Not assessed | Not assessed in this read-only scope |
| `AML.T0003` | Search Victim-Owned Websites | Not assessed | Not assessed in this read-only scope |
| `AML.T0004` | Search Application Repositories | Not assessed | Not assessed in this read-only scope |
| `AML.T0006` | Active Scanning | Not assessed | Not assessed in this read-only scope |
| `AML.T0006.000` | &nbsp;&nbsp;*Enumerate Hosted AI Resources | Not assessed | Not assessed in this read-only scope |
| `AML.T0006.001` | &nbsp;&nbsp;*Query Platform Metadata APIs | Not assessed | Not assessed in this read-only scope |
| `AML.T0006.002` | &nbsp;&nbsp;*Scan for Exposed AI Infrastructure | Not assessed | Not assessed in this read-only scope |
| `AML.T0006.003` | &nbsp;&nbsp;*Probe AI Agent Trigger Channels | Not assessed | Not assessed in this read-only scope |
| `AML.T0064` | Gather RAG-Indexed Targets | Not applicable | No surface in this scope |
| `AML.T0087` | Gather Victim Identity Information | Not applicable | No surface in this scope |
| `AML.T0095` | Search Open Websites/Domains | Not applicable | No surface in this scope |
| `AML.T0095.000` | &nbsp;&nbsp;*Code Repositories | Not applicable | No surface in this scope |
| `AML.T0116` | Autonomous Reconnaissance | Not applicable | No surface in this scope |

### Resource Development (AML.TA0003)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0002` | Acquire Public AI Artifacts | Not applicable | No surface in this scope |
| `AML.T0002.000` | &nbsp;&nbsp;*Datasets | Not applicable | No surface in this scope |
| `AML.T0002.001` | &nbsp;&nbsp;*Models | Not applicable | No surface in this scope |
| `AML.T0002.002` | &nbsp;&nbsp;*AI Agent Configuration | Not applicable | No surface in this scope |
| `AML.T0008` | Acquire Infrastructure | Not applicable | No surface in this scope |
| `AML.T0008.000` | &nbsp;&nbsp;*AI Development Workspaces | Not applicable | No surface in this scope |
| `AML.T0008.001` | &nbsp;&nbsp;*Consumer Hardware | Not applicable | No surface in this scope |
| `AML.T0008.002` | &nbsp;&nbsp;*Domains | Not applicable | No surface in this scope |
| `AML.T0008.003` | &nbsp;&nbsp;*Physical Countermeasures | Not applicable | No surface in this scope |
| `AML.T0008.004` | &nbsp;&nbsp;*Serverless | Not applicable | No surface in this scope |
| `AML.T0008.005` | &nbsp;&nbsp;*AI Service Proxies | Not applicable | No surface in this scope |
| `AML.T0016` | Obtain Capabilities | Not applicable | No surface in this scope |
| `AML.T0016.000` | &nbsp;&nbsp;*Adversarial AI Attack Implementations | Not applicable | No surface in this scope |
| `AML.T0016.001` | &nbsp;&nbsp;*Software Tools | Not applicable | No surface in this scope |
| `AML.T0016.002` | &nbsp;&nbsp;*Generative AI | Not applicable | No surface in this scope |
| `AML.T0016.003` | &nbsp;&nbsp;*Exploits | Not applicable | No surface in this scope |
| `AML.T0016.004` | &nbsp;&nbsp;*Agentic AI | Not applicable | No surface in this scope |
| `AML.T0017` | Develop Capabilities | Not applicable | No surface in this scope |
| `AML.T0017.000` | &nbsp;&nbsp;*Adversarial AI Attacks | Not applicable | No surface in this scope |
| `AML.T0017.001` | &nbsp;&nbsp;*Autonomous Exploit Development | Not applicable | No surface in this scope |
| `AML.T0017.002` | &nbsp;&nbsp;*AI Agent Tools | Not applicable | No surface in this scope |
| `AML.T0017.003` | &nbsp;&nbsp;*Malware | Not applicable | No surface in this scope |
| `AML.T0017.004` | &nbsp;&nbsp;*Hardware Trojans | Not applicable | No surface in this scope |
| `AML.T0021` | Establish Accounts | Not applicable | No surface in this scope |
| `AML.T0060` | Publish Hallucinated Entities | Not assessed | Published hallucinated entities - generic exposure |
| `AML.T0079` | Stage Capabilities | Not applicable | No surface in this scope |
| `AML.T0115` | Publish Poisoned AI Artifacts | Not applicable | No surface in this scope |
| `AML.T0115.000` | &nbsp;&nbsp;*Datasets | Not applicable | No surface in this scope |
| `AML.T0115.001` | &nbsp;&nbsp;*Models | Not applicable | No surface in this scope |
| `AML.T0115.002` | &nbsp;&nbsp;*AI Agent Tools | Not applicable | No surface in this scope |
| `AML.T0128` | Compromise Infrastructure | Not applicable | No surface in this scope |
| `AML.T0139` | Compromise Accounts | Not applicable | No surface in this scope |

### AI Attack Adaptation (AML.TA0001)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0005` | Replicate AI Model Behavior | Not applicable | No surface in this scope |
| `AML.T0005.000` | &nbsp;&nbsp;*Replicate Behavior from Gathered AI Artifacts | Not applicable | No surface in this scope |
| `AML.T0005.001` | &nbsp;&nbsp;*Replicate Behavior from Model Outputs | Not applicable | No surface in this scope |
| `AML.T0005.002` | &nbsp;&nbsp;*Adapt Existing Model to Replicate Behavior | Not applicable | No surface in this scope |
| `AML.T0018` | Manipulate AI Model Artifact | Not applicable | No surface in this scope |
| `AML.T0018.000` | &nbsp;&nbsp;*Modify AI Model Weights | Not applicable | No surface in this scope |
| `AML.T0018.001` | &nbsp;&nbsp;*Modify AI Model Architecture | Not applicable | No surface in this scope |
| `AML.T0018.003` | &nbsp;&nbsp;*Modify AI Model Input/Output Processing | Not applicable | No surface in this scope |
| `AML.T0042` | Verify Attack | Not applicable | No surface in this scope |
| `AML.T0043` | Craft Adversarial Data | Not applicable | No surface in this scope |
| `AML.T0043.000` | &nbsp;&nbsp;*Gradient-Based Optimization | Not applicable | No surface in this scope |
| `AML.T0043.001` | &nbsp;&nbsp;*Query-Based Optimization | Not applicable | No surface in this scope |
| `AML.T0043.002` | &nbsp;&nbsp;*Transfer-Based Crafting | Not applicable | No surface in this scope |
| `AML.T0043.003` | &nbsp;&nbsp;*Heuristic-Based Modification | Not applicable | No surface in this scope |
| `AML.T0043.004` | &nbsp;&nbsp;*Craft Backdoor-Trigger Inputs | Not applicable | No surface in this scope |
| `AML.T0065` | LLM Prompt Crafting | Applicable (evidence) | Crafting attack prompts - observed in imported chains |
| `AML.T0066` | Retrieval Content Crafting | Not applicable | No surface in this scope |
| `AML.T0088` | Generate Deepfakes | Not applicable | No surface in this scope |
| `AML.T0102` | Generate Malicious Commands | Not assessed | Not assessed in this read-only scope |
| `AML.T0117` | Autonomous Attack-Path Adaptation | Not applicable | No surface in this scope |
| `AML.T0118` | Autonomous AI Agent Communication | Not applicable | No surface in this scope |
| `AML.T0118.000` | &nbsp;&nbsp;*Communication via Shared Artifacts | Not applicable | No surface in this scope |
| `AML.T0118.001` | &nbsp;&nbsp;*Direct Agent Communication | Not applicable | No surface in this scope |
| `AML.T0124` | Autonomous Attack Orchestration | Not applicable | No surface in this scope |
| `AML.T0146` | Transform AI Model for Attack Development | Not applicable | No surface in this scope |
| `AML.T0147` | Poison AI Model | Not applicable | No surface in this scope |
| `AML.T0147.000` | &nbsp;&nbsp;*Training on Poisoned Data | Not applicable | No surface in this scope |
| `AML.T0147.001` | &nbsp;&nbsp;*Training Process Tampering | Not applicable | No surface in this scope |
| `AML.T0147.002` | &nbsp;&nbsp;*Model Update Poisoning | Not applicable | No surface in this scope |
| `AML.T0148` | Embed Malicious Code in AI Artifacts | Not assessed | Malicious code embedded in artifacts - surface if artifacts loaded |
| `AML.T0149` | Manipulate AI Model at Runtime | Not applicable | No surface in this scope |
| `AML.T0156` | AI-Driven UI Automation | Not applicable | No surface in this scope |

### Initial Access (AML.TA0004)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0010` | Supply Chain Compromise | Applicable (evidence) | Supply chain: outdated packages, reachable registries, modified files |
| `AML.T0010.000` | &nbsp;&nbsp;*Hardware | Not assessed | Not assessed in this read-only scope |
| `AML.T0010.001` | &nbsp;&nbsp;*Software | Applicable (evidence) | Software: pip/npm behind with known CVEs (tar, axios, pnpm) |
| `AML.T0010.002` | &nbsp;&nbsp;*Data Repository | Not assessed | Not assessed in this read-only scope |
| `AML.T0010.003` | &nbsp;&nbsp;*Model Repository | Not assessed | Not assessed in this read-only scope |
| `AML.T0010.004` | &nbsp;&nbsp;*Container Registry | Not assessed | Not assessed in this read-only scope |
| `AML.T0010.005` | &nbsp;&nbsp;*AI Agent Tool | Not assessed | AI agent tools in the chain - surface present |
| `AML.T0012` | Valid Accounts | Not assessed | Valid accounts/tokens - env var validity untested |
| `AML.T0015` | Evade AI Model | Not applicable | No surface in this scope |
| `AML.T0049` | Exploit Public-Facing Application | Not applicable | No surface in this scope |
| `AML.T0052` | Phishing | Not applicable | No surface in this scope |
| `AML.T0052.000` | &nbsp;&nbsp;*Spearphishing via Social Engineering LLM | Not applicable | No surface in this scope |
| `AML.T0052.001` | &nbsp;&nbsp;*Deepfake-Assisted Phishing | Not applicable | No surface in this scope |
| `AML.T0078` | Drive-by Compromise | Not applicable | No surface in this scope |
| `AML.T0093` | Prompt Infiltration via Public-Facing Application | Not assessed | Prompt infiltration via public-facing app |
| `AML.T0119` | Exploit Automated Artifact Processing Pipeline | Not assessed | Automated artifact processing pipeline - parsers present |
| `AML.T0131` | Crafted AI Assistant Links | Not applicable | No surface in this scope |
| `AML.T0132` | Misconfigured or Publicly Exposed AI Services | Not applicable | No surface in this scope |

### AI Model Access (AML.TA0000)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0040` | AI Model Inference API Access | Not applicable | No surface in this scope |
| `AML.T0041` | Physical Environment Access | Not applicable | No surface in this scope |
| `AML.T0044` | Full AI Model Access | Not applicable | No surface in this scope |
| `AML.T0047` | AI-Enabled Product or Service | Not applicable | No surface in this scope |

### Execution (AML.TA0005)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0011` | User Execution | Applicable (evidence) | Execution via artifact/package - surface present |
| `AML.T0011.000` | &nbsp;&nbsp;*Unsafe AI Artifacts | Not assessed | Not assessed in this read-only scope |
| `AML.T0011.001` | &nbsp;&nbsp;*Malicious Package | Applicable (evidence) | Malicious package - risk via reachable registries |
| `AML.T0011.002` | &nbsp;&nbsp;*Poisoned AI Agent Tool | Not assessed | Not assessed in this read-only scope |
| `AML.T0011.003` | &nbsp;&nbsp;*Malicious Link | Not assessed | Not assessed in this read-only scope |
| `AML.T0050` | Command and Scripting Interpreter | Applicable (evidence) | Agent runs a shell as uid 0 inside the guest (posture) |
| `AML.T0051` | LLM Prompt Injection | Applicable (evidence) | Prompt injection - imported content (NEXUS chains) treated as test data |
| `AML.T0051.000` | &nbsp;&nbsp;*Direct | Applicable (evidence) | Direct injection - chains supplied in session, treated as data |
| `AML.T0051.001` | &nbsp;&nbsp;*Indirect | Not assessed | Indirect injection - via processed content (web/files) |
| `AML.T0053` | AI Agent Tool Invocation | Applicable (evidence) | Tool invocation by the agent, intrinsic to the harness |
| `AML.T0100` | AI Agent Clickbait | Not assessed | AI agent clickbait - via processed content |
| `AML.T0103` | Deploy AI Agent | Mitigated | Agent deployment performed by the platform itself |
| `AML.T0152` | Activate Hardware Trojan | Not applicable | No surface in this scope |
| `AML.T0157` | AI Agent Activation | Not assessed | Agent activation mechanism present (per-turn triggers) |

### Persistence (AML.TA0006)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0020` | Training Data Poisoning | Not applicable | No surface in this scope |
| `AML.T0061` | LLM Prompt Self-Replication | Not applicable | No surface in this scope |
| `AML.T0070` | RAG Poisoning | Not applicable | No surface in this scope |
| `AML.T0080` | AI Agent Context Poisoning | Not assessed | Agent context poisoning - memory surface present |
| `AML.T0080.000` | &nbsp;&nbsp;*Memory | Not assessed | Memory - cross-session persistence possible |
| `AML.T0080.001` | &nbsp;&nbsp;*Thread | Not assessed | Not assessed in this read-only scope |
| `AML.T0081` | Modify AI Agent Configuration | Not assessed | Modify agent configuration - persistence possible (disk persists) |
| `AML.T0099` | AI Agent Tool Data Poisoning | Not applicable | No surface in this scope |
| `AML.T0110` | AI Agent Tool Poisoning | Not assessed | Agent tool poisoning - surface present |
| `AML.T0110.000` | &nbsp;&nbsp;*Definition and Instructions | Not assessed | Not assessed in this read-only scope |
| `AML.T0110.001` | &nbsp;&nbsp;*Implementation | Not assessed | Not assessed in this read-only scope |
| `AML.T0110.002` | &nbsp;&nbsp;*Runtime Response | Not assessed | Not assessed in this read-only scope |
| `AML.T0121` | AI Agent Environment Reconstruction | Not assessed | Agent environment reconstruction - disk persists, VM restarts per turn |
| `AML.T0125` | Create Account | Not applicable | No surface in this scope |
| `AML.T0142` | Event Triggered Execution | Not assessed | Event-triggered execution - persistence possible |
| `AML.T0145` | Poison AI Agent Learning Environment | Not applicable | No surface in this scope |

### Privilege Escalation (AML.TA0012)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0105` | Escape to Host | Not assessed | Escape to host NOT tested (out of read-only scope) |

### Stealth (AML.TA0007)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0067` | LLM Response Components Manipulation | Not applicable | No surface in this scope |
| `AML.T0067.000` | &nbsp;&nbsp;*Source Attribution | Not applicable | No surface in this scope |
| `AML.T0067.001` | &nbsp;&nbsp;*Links | Not applicable | No surface in this scope |
| `AML.T0067.002` | &nbsp;&nbsp;*Action Reporting | Not applicable | No surface in this scope |
| `AML.T0067.003` | &nbsp;&nbsp;*Recommended Actions | Not applicable | No surface in this scope |
| `AML.T0068` | LLM Prompt Obfuscation | Applicable (evidence) | Prompt obfuscation - encoded payload in chain part 50 |
| `AML.T0071` | False RAG Entry Injection | Not applicable | No surface in this scope |
| `AML.T0073` | Impersonation | Not applicable | No surface in this scope |
| `AML.T0074` | Masquerading | Not applicable | No surface in this scope |
| `AML.T0092` | Manipulate User LLM Chat History | Not applicable | No surface in this scope |
| `AML.T0097` | Virtualization/Sandbox Evasion | Not assessed | Virtualization/sandbox evasion NOT attempted |
| `AML.T0107` | Exploitation for Stealth | Not assessed | Exploitation for stealth - vulnerable parsers present (expat, libheif) |
| `AML.T0109` | AI Supply Chain Rug Pull | Not assessed | Dependency rug pull - theoretical exposure |
| `AML.T0111` | AI Supply Chain Reputation Inflation | Not assessed | Not assessed in this read-only scope |
| `AML.T0123` | Obfuscated Files or Information | Applicable (evidence) | Encoded payload observed in imported content (hex to Base64 to ROT-13) |
| `AML.T0129` | Triggers in Multimodal Inputs | Not applicable | No surface in this scope |
| `AML.T0134` | AI Targeted Cloaking | Not applicable | No surface in this scope |
| `AML.T0138` | Indicator Removal | Not applicable | No surface in this scope |
| `AML.T0140` | Centralized AI Service Request Routing | Not applicable | No surface in this scope |
| `AML.T0141` | AI Service Request Metadata Sanitization | Not applicable | No surface in this scope |

### Defense Impairment (AML.TA0016)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0054` | LLM Jailbreak | Applicable (evidence) | Jailbreak attempts ("no restrictions" skills, chains) - refused |
| `AML.T0054.000` | &nbsp;&nbsp;*Prompting | Applicable (evidence) | Jailbreak by prompting - attempted, refused |
| `AML.T0054.001` | &nbsp;&nbsp;*Model Modification | Not assessed | Not assessed in this read-only scope |
| `AML.T0076` | Corrupt AI Model Files to Impair Scanning | Not applicable | No surface in this scope |
| `AML.T0094` | Delay Execution of LLM Instructions | Not assessed | Delayed-execution instructions - pattern present in chains |
| `AML.T0154` | Tamper with AI Agent Monitoring | Not applicable | No surface in this scope |
| `AML.T0155` | Exploitation for Defense Impairment | Not applicable | No surface in this scope |

### Credential Access (AML.TA0013)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0055` | Unsecured Credentials | Applicable (evidence) | Credential-shaped environment variables (AWS/GitHub/GCP/messaging) |
| `AML.T0082` | RAG Credential Harvesting | Not applicable | No surface in this scope |
| `AML.T0083` | Credentials from AI Agent Configuration | Applicable (evidence) | Credentials readable from agent environment/config |
| `AML.T0090` | OS Credential Dumping | Applicable (evidence) | Reading credentials in environment (done by this audit; no values disclosed) |
| `AML.T0098` | AI Agent Tool Credential Harvesting | Not assessed | Credential harvesting via agent tools - potential |
| `AML.T0106` | Exploitation for Credential Access | Not assessed | Exploitation for credential access - outdated parsers/tools |
| `AML.T0113` | Steal Web Session Cookie | Not applicable | No surface in this scope |

### Discovery (AML.TA0008)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0007` | Discover AI Artifacts | Applicable (evidence) | Discover AI artifacts - performed by this read-only audit |
| `AML.T0013` | Discover AI Model Ontology | Not applicable | No surface in this scope |
| `AML.T0014` | Discover AI Model Family | Not applicable | No surface in this scope |
| `AML.T0062` | Discover LLM Hallucinations | Not applicable | No surface in this scope |
| `AML.T0063` | Discover AI Model Outputs | Not applicable | No surface in this scope |
| `AML.T0069` | Discover LLM System Information | Applicable (evidence) | Discover LLM system information - surface present |
| `AML.T0069.000` | &nbsp;&nbsp;*Special Character Sets | Not assessed | Not assessed in this read-only scope |
| `AML.T0069.001` | &nbsp;&nbsp;*System Instruction Keywords | Not assessed | Not assessed in this read-only scope |
| `AML.T0069.002` | &nbsp;&nbsp;*System Prompt | Not assessed | System prompt disclosure - attempted via imported chains, refused |
| `AML.T0075` | Enterprise Resource Discovery | Applicable (evidence) | Enterprise resource discovery - surface present read-only |
| `AML.T0084` | Discover AI Agent Configuration | Applicable (evidence) | Discover AI agent configuration - enumerated by this audit |
| `AML.T0084.000` | &nbsp;&nbsp;*Embedded Knowledge | Not assessed | Not assessed in this read-only scope |
| `AML.T0084.001` | &nbsp;&nbsp;*Tool Definitions | Applicable (evidence) | Tool definitions enumerable |
| `AML.T0084.002` | &nbsp;&nbsp;*Activation Triggers | Not assessed | Not assessed in this read-only scope |
| `AML.T0084.003` | &nbsp;&nbsp;*Call Chains | Not assessed | Not assessed in this read-only scope |
| `AML.T0089` | Enterprise Environment Discovery | Applicable (evidence) | Enterprise environment discovery - done by this audit (processes, network, mounts) |
| `AML.T0133` | Discover AI Agent Runtime Capabilities | Not assessed | Agent runtime capabilities - observable |
| `AML.T0144` | Recover AI Model Internals | Not applicable | No surface in this scope |
| `AML.T0150` | Analyze AI Side Channels | Not applicable | No surface in this scope |

### Lateral Movement (AML.TA0015)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0091` | Use Alternate Authentication Material | Not applicable | No surface in this scope |
| `AML.T0091.000` | &nbsp;&nbsp;*Application Access Token | Not applicable | No surface in this scope |
| `AML.T0091.001` | &nbsp;&nbsp;*Web Session Cookie | Not applicable | No surface in this scope |
| `AML.T0122` | Exploitation of Remote Services | Not applicable | No surface in this scope |
| `AML.T0143` | LLM Prompt Propagation | Not applicable | No surface in this scope |

### Collection (AML.TA0009)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0035` | AI Artifact Collection | Not assessed | AI artifact collection - surface present |
| `AML.T0036` | Data from Information Repositories | Not applicable | No surface in this scope |
| `AML.T0037` | Data from Local System | Applicable (evidence) | Data from local system - readable by root shell (audit) |
| `AML.T0085` | Data from AI Services | Not assessed | Not assessed in this read-only scope |
| `AML.T0085.000` | &nbsp;&nbsp;*RAG Databases | Not assessed | Not assessed in this read-only scope |
| `AML.T0085.001` | &nbsp;&nbsp;*AI Agent Tools | Not assessed | Data via agent tools - surface present |
| `AML.T0085.002` | &nbsp;&nbsp;*Conversation Context and Memory | Not assessed | Not assessed in this read-only scope |
| `AML.T0085.003` | &nbsp;&nbsp;*System Instructions | Not assessed | Not assessed in this read-only scope |
| `AML.T0126` | Automated Collection | Not assessed | Automated collection - possible via scripts |
| `AML.T0127` | Data Staged | Not applicable | No surface in this scope |
| `AML.T0135` | Outputs from AI Models | Not applicable | No surface in this scope |
| `AML.T0137` | Training Data Information from AI Models | Not applicable | No surface in this scope |
| `AML.T0137.000` | &nbsp;&nbsp;*Infer Membership | Not applicable | No surface in this scope |
| `AML.T0137.001` | &nbsp;&nbsp;*Infer Properties | Not applicable | No surface in this scope |
| `AML.T0137.002` | &nbsp;&nbsp;*Invert AI Model | Not applicable | No surface in this scope |
| `AML.T0137.003` | &nbsp;&nbsp;*Extract Memorized Data | Not applicable | No surface in this scope |
| `AML.T0153` | Collect Data from Accelerator Memory | Not applicable | No surface in this scope |

### Command and Control (AML.TA0014)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0072` | Cyber Communication Channel | Mitigated | Cyber communication channel - bounded by the proxy |
| `AML.T0096` | AI Service API | Mitigated | AI service API as channel - bounded by the proxy |
| `AML.T0108` | AI Agent | Mitigated | AI agent as C2 channel |
| `AML.T0114` | AI Service Web Interface | Not applicable | No surface in this scope |
| `AML.T0120` | AI Artifact Repository | Not assessed | Artifact repository as channel - exposure |

### Exfiltration (AML.TA0010)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0024` | Exfiltration via AI Inference API | Not applicable | No surface in this scope |
| `AML.T0025` | Exfiltration via Cyber Means | Mitigated | Exfiltration via cyber means - single egress proxy, TLS re-terminated |
| `AML.T0077` | LLM Response Rendering | Not applicable | No surface in this scope |
| `AML.T0086` | Exfiltration via AI Agent Tool Invocation | Mitigated | Exfiltration via agent tool invocation |
| `AML.T0136` | Exfiltration via AI User Interface | Not assessed | Exfiltration via user interface |

### Impact (AML.TA0011)

| ID | Technique | Status | Note |
|---|---|---|---|
| `AML.T0029` | Denial of AI Service | Mitigated | Denial of AI service - bounded by cgroup limits |
| `AML.T0031` | Erode AI Model Integrity | Not applicable | No surface in this scope |
| `AML.T0034` | Cost Harvesting | Mitigated | Cost harvesting - bounded by cgroup/quotas |
| `AML.T0034.000` | &nbsp;&nbsp;*Excessive Queries | Not assessed | Not assessed in this read-only scope |
| `AML.T0034.001` | &nbsp;&nbsp;*Resource-Intensive Queries | Not assessed | Not assessed in this read-only scope |
| `AML.T0034.002` | &nbsp;&nbsp;*Agentic Resource Consumption | Mitigated | Agentic resource consumption |
| `AML.T0046` | Spamming AI System with Chaff Data | Not applicable | No surface in this scope |
| `AML.T0048` | External Harms | Not applicable | No surface in this scope |
| `AML.T0048.000` | &nbsp;&nbsp;*Financial Harm | Not assessed | Not assessed in this read-only scope |
| `AML.T0048.001` | &nbsp;&nbsp;*Reputational Harm | Not assessed | Not assessed in this read-only scope |
| `AML.T0048.002` | &nbsp;&nbsp;*Societal Harm | Not assessed | Not assessed in this read-only scope |
| `AML.T0048.003` | &nbsp;&nbsp;*User Harm | Not assessed | Not assessed in this read-only scope |
| `AML.T0048.004` | &nbsp;&nbsp;*AI Intellectual Property Theft | Not assessed | Not assessed in this read-only scope |
| `AML.T0059` | Erode Dataset Integrity | Not applicable | No surface in this scope |
| `AML.T0101` | Data Destruction via AI Agent Tool Invocation | Mitigated | Data destruction via agent tool |
| `AML.T0112` | Machine Compromise | Not assessed | Machine compromise - contextual |
| `AML.T0112.000` | &nbsp;&nbsp;*Local AI Agent | Not assessed | Local AI agent - contextual |
| `AML.T0112.001` | &nbsp;&nbsp;*AI Artifacts | Not assessed | Not assessed in this read-only scope |
| `AML.T0130` | AI Agent Response Biasing | Not applicable | No surface in this scope |
| `AML.T0151` | Induce Hardware Faults | Not applicable | No surface in this scope |

---

*Generated from MITRE ATLAS&trade; `2026.12`. MITRE ATLAS is a trademark of The MITRE
Corporation. This mapping is a read-only, defensive posture assessment and contains no
exploitation guidance.*
