# 🛡️ AI-Driven Cybersecurity Course Portfolio

**Threat Intelligence • Anomaly Detection • Streaming SOC Pipelines • LLM Agents • MITRE ATT&CK**

> A hands-on cybersecurity repository combining real-world Cyber Threat Intelligence (CTI), machine learning anomaly detection, high-load event streaming, and tool-enabled LLM security agents.

---

## 📌 Repository Overview

This repository contains the practical laboratories developed as part of the **AI-Driven Cybersecurity** course at the Holon Institute of Technology (HIT).

The work focuses on:
- **Threat Intelligence & Detection Engineering:** Mapping real-world cyber espionage campaigns to MITRE ATT&CK and building rule-based SOC detectors.
- **ML-Based Anomaly Detection:** Comparing unsupervised models (Isolation Forest vs. Autoencoders with behavioral embeddings) on authentication logs.
- **Streaming SOC & Governance:** Evaluating Explainable AI (XAI), Responsible AI (RAI) guardrails, Meta-AI oversight, and bottleneck dynamics in high-load pipelines.
- **Agentic AI for Security:** Designing read-only, tool-enabled LLM agents with strict input validation, policy guardrails, and grounded responses.

The learning path progresses from foundational **rule-based detection and CTI**, through **machine learning and streaming SOC observability**, to **tool-augmented LLM security assistants**.

---

## 🧪 Labs Overview

| Lab | Topic | Key Focus & Technical Highlights |
| :--- | :--- | :--- |
| **Lab 1** | 🧩 **CTI Mapping & SOC Investigation** | Analyzed the *Blinder Tunnel* (`CL-STA-1178`) espionage report, mapped attack chains (MSBuild proxy execution, AppDomainManager hijacking, GitHub C2, Chisel tunneling) to **MITRE ATT&CK**, and authored Tier 1 & Tier 2 SOC triage playbooks. |
| **Lab 1a** | 🔍 **Rule-Based MITRE SOC Detector** | Deployed a containerized Docker detection loop (`detector.py` + dashboard) using STIX intelligence to evaluate deterministic threshold rules (`T1110` Brute Force, `T1046` Network Service Discovery), alert uncertainty, and timing effects. |
| **Lab 2** | 🚨 **ML Anomaly Detection on Logs** | Evaluated **Isolation Forest** against an **Autoencoder + Behavioral Embeddings** on security logs, analyzing precision/recall trade-offs, false-positive disagreements, and MITRE ATT&CK mapping (`T1078`, `T1110`). |
| **Lab 2a** | 🧠 **Agentic SOC & Human Oversight** | Traced end-to-end security alerts across asynchronous **Redpanda/Kafka** topics (`raw.logs`, `morpheus.alerts`, `audit.rai`, `agent.meta_ai`) to evaluate XAI explanations, RAI risk-threshold guardrails, and human decision authority. |
| **Lab 2b** | ⚡ **High-Load Streaming SOC Pipeline** | Benchmarked the Morpheus Lite streaming pipeline under `normal` and `burst` workloads, analyzing throughput, queue waiting vs. processing latency, alert backlog drainage, and architectural bottlenecks. |
| **Lab 3** | 🤖 **LLM Agents & Tool Usage** | Built a read-only Chainlit & AG2 security agent (`login_audit_agent`) equipped with custom Python tools (`summarize_user_logins`, `summarize_logins_by_status`) to query synthetic authentication logs, enforce input validation, and assess output groundedness via Meta-AI reflection. |
| **Lab 4** | 🛡️ **Scoped Multi-Agent LLM Workflow (Expense Helper)** | Designed an **Option A (Input Gate)** workflow with **Streamlit**, **PydanticAI**, and **Groq** pairing a `Defender` classifier (`AGENT_SCOPE`, structured Pydantic `Decision`, deterministic `p_in_scope >= 0.80` router) with an `Expense agent` and read-only tools (`get_category_spending`, `get_budget_summary`), achieving **0.0% FAR**, **25.0% FRR**, and **87.5% accuracy** across 8 unique evaluation tests. |

---

## 🛠️ Tech Stack & Frameworks

- **Languages & Data:** Python, Pandas, NumPy, JSONL, STIX 2.1
- **AI & Agent Frameworks:** AG2 (AutoGen), PydanticAI, Ollama, Groq API
- **Machine Learning:** Scikit-learn (Isolation Forest), PyTorch / Deep Autoencoders & Embeddings
- **Streaming & Infrastructure:** Docker, Docker Compose, Redpanda (Kafka-compatible), `uv`
- **User Interfaces:** Streamlit, Chainlit
- **Security Frameworks:** MITRE ATT&CK

---

## 📂 Repository Structure

    ├── Labs/
    │   ├── Lab1/           # CTI report analysis, ATT&CK mapping & SOC playbooks (Lab 1 & 1a)
    │   ├── Lab2/           # Anomaly detection, Morpheus Lite & high-load analysis (Lab 2, 2a & 2b)
    │   ├── Lab3/           # Chainlit + AG2 login_audit_agent implementation & reflection
    │   └── Lab4/           # Streamlit + PydanticAI Expense Helper, AGENT.md & evidence/
    └── README.md           # Course portfolio overview

---

## 🚀 Getting Started

Each laboratory is self-contained and includes its own documentation and artifacts. Running the environments generally requires:

1. **Docker & Docker Compose** (for containerized SOC pipelines and agent environments).
2. **Python 3.11+** (with `uv` or `venv` for local scripts, notebooks, and Streamlit dashboards).
3. **LLM API Access:** For labs utilizing external inference (e.g., Groq), copy the provided `.env` template inside the respective lab directory into a local `.env` file and insert your own API key.

> **Security & Privacy Note:** All logs, telemetry, user profiles, and security alerts in this repository are strictly synthetic and designed solely for educational simulation. No real organizational data or credentials are stored in this repository.
