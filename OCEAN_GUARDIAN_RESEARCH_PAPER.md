# Ocean Guardian AI: A 4-Layer Explainable Multi-Agent System for IoT-Based Aquaculture Security

**Author:** Tran Thi Thuy Quyen  
**Student ID:** CE200993  
**Institution:** FPT University - Can Tho Campus  
**Major:** Information Assurance  
**Email:** quyentttiace200993@gmail.com  
**Date:** April 2026

---

## Abstract

The digital transformation of agriculture has introduced Internet of Things (IoT) sensors into aquaculture, enhancing productivity through real-time monitoring of critical water parameters such as Dissolved Oxygen (DO), pH, and temperature. However, the adoption of lightweight protocols like MQTT exposes these cyber-physical systems to sophisticated cyber-attacks, including MQTT injection, data poisoning, and replay attacks, potentially causing catastrophic economic losses. This paper presents **Ocean Guardian AI**, a novel 3-Agent Multi-Agent System (MAS) incorporating a 4-Layer Explainable Artificial Intelligence (XAI) framework specifically designed for aquaculture security. 

Our hybrid architecture integrates Edge computing (Raspberry Pi 4) for real-time anomaly detection using Isolation Forest, LSTM autoencoders, and Suricata IDS, reducing cloud bandwidth by 80%. A Cloud Orchestrator Agent utilizing Gemini 2.0 Flash synthesizes cross-domain evidence via Chain-of-Thought (CoT) reasoning and FAISS k-NN historical memory. The 4-Layer XAI design transforms opaque neural network outputs into human-readable causal chains, enabling non-expert farm operators to distinguish between sensor calibration faults and malicious external threats. Evaluated through a rigorous 100-trial Latin-square factorial experiment, the system achieved a Detection Rate (DR) of 93.4% and an F1-Score of 0.94, outperforming state-of-the-art baselines. Furthermore, the 95th percentile latency (T₉₅) remained under 20ms, proving its viability for real-time critical infrastructure protection. This research establishes a robust blueprint for trustworthy AI deployment in rural IoT applications.

**Keywords:** Multi-Agent System, Explainable AI, IoT Security, Aquaculture, MQTT Protocol, LSTM, Edge Computing.

---

## 1. Introduction

### 1.1 Background and Motivation
Modern aquaculture relies on precision farming techniques where thousands of IoT sensors continuously monitor environmental parameters. These sensors primarily communicate using the Message Queuing Telemetry Transport (MQTT) protocol. While MQTT is lightweight and suitable for constrained devices, its baseline security is often insufficient against advanced persistent threats in cyber-physical systems (CPS). Cyber-attacks targeting these sensors—such as spoofing DO levels or altering pH readings—can trick automated feeding and aeration systems, leading to mass mortality of aquatic life and staggering economic damages.

### 1.2 The Trust and Transparency Gap
Applying Artificial Intelligence (AI) to intrusion detection systems (IDS) has proven highly effective. However, deep learning models often operate as "black boxes." When an alarm triggers indicating an "anomaly in DO levels," a non-technical farm operator faces a critical dilemma: Is the sensor malfunctioning (e.g., bio-fouling or calibration drift), or is an attacker injecting malicious data? Without transparent explanations, operators suffer from alert fatigue and lose trust in the automated system. 

### 1.3 Research Questions
**RQ1:** How can a 3-agent Edge-Cloud architecture optimize latency and bandwidth while accurately detecting MQTT-layer attacks (A1-A5) in aquaculture IoT?
**RQ2:** To what extent can a 4-Layer XAI framework utilizing LLM-based Chain-of-Thought (CoT) reasoning improve diagnostic transparency for non-expert operators compared to traditional black-box IDS?
**RQ3:** Does the proposed Multi-Agent System demonstrate statistically significant improvements in Detection Rate (DR) and False Positive Rate (FPR) compared to isolated baseline models (Z-score, Suricata, and LSTM)?

### 1.4 Contributions
1. **Taxonomy & Simulation of Attacks:** We define 5 precise attack vectors (A1: MQTT Injection, A2: Replay, A3: Sensor Drift, A4: Unauthorized Device, A5: Data Poisoning) tailored for aquaculture and provide an open-source simulation toolkit.
2. **Hybrid 3-Agent Architecture:** A dual-layer (Edge-Cloud) multi-agent pipeline combining spatial analysis (Isolation Forest), temporal sequence reconstruction (LSTM), and network rule-matching (Suricata 7.0).
3. **4-Layer XAI Framework:** A structured explainability model integrating feature-level attributions (SHAP), rule-level triggers, causal chain reasoning (Gemini 2.0 Flash), and actionable operator reports.
4. **Rigorous Statistical Evaluation:** A 100-trial Latin-square factorial design with Bonferroni-corrected paired t-tests confirming the system's statistical superiority.

---

## 2. System Architecture

### 2.1 The 3-Agent MAS Framework

![MAS Framework Architecture](results/figures/mas_architecture.png)
*Figure 1: Ocean Guardian AI 3-Agent Architecture showing IoT, Edge, and Cloud Layers.*

The system distributes cognitive payload across three specialized agents:
1. **Sensor & Data Integrity Agent (Edge):** Processes raw MQTT payloads. Applies Z-score filtering to trim noise, Isolation Forest with SHAP TreeExplainer for spatial anomalies, and an LSTM Autoencoder (window=30) for temporal anomalies.
2. **Network Security Agent (Edge):** Employs Suricata 7.0 with custom MQTT rules (SID 9001-9005) alongside HMAC-SHA256 signature validation and MAC address whitelisting. 
3. **Orchestrator & Response Agent (Cloud):** Invoked only when Edge agents flag potential threats. Utilizes Google Cloud Run, FAISS k-NN for historical context, and Gemini 2.0 Flash for multi-stream data synthesis.

### 2.2 Four-Layer Explainable AI (XAI) Design

![4-Layer XAI Design](results/figures/xai_layers.png)
*Figure 2: The 4-Layer Explainable AI flow.*

To bridge the gap between high-dimensional math and farm operator logic, we propose a 4-Layer XAI structure:
* **L1 - Feature Evidence:** Quantitative derivations including LSTM reconstruction error (ε), SHAP feature attributions, and localized anomaly scores.
* **L2 - Rule-Based Transparency:** Deterministic security checks (e.g., "Suricata SID 9001: MQTT Auth Credentials Mismatch").
* **L3 - Causal Chain Reasoning:** The Gemini Orchestrator performs 4-step CoT: Evidence Enumeration → Cross-Domain Correlation → Severity Justification → Recommendation Formulation.
* **L4 - Incident Report:** An auditable, structured JSON output summarizing the threat severity, calibrated confidence percentage, and deterministic counter-measures (e.g., Firebase RTDB device isolation).

---

## 3. Experimental Methodology

### 3.1 Datasets and Simulation
Given the lack of publicly available attacked aquaculture datasets, we developed a high-fidelity cyber-physical simulator mimicking an Atlas Scientific EZO and DS18B20 sensor network over MQTT. Normal baselines were modeled on USGS aquaculture time-series data. We injected the five target attack classes (A1-A5).

### 3.2 Evaluation Metrics
The framework's efficacy was measured using standard cyber-security metrics:
* **Detection Rate (DR):** TP / (TP + FN)
* **False Positive Rate (FPR):** FP / (FP + TN)
* **F1-Score:** Harmonic mean of precision and recall.
* **Latency (T₉₅):** 95th percentile end-to-end processing time from sensor to operator dashboard.

### 3.3 Experimental Design
We executed a 4×5 mixed factorial experiment. 
* **Conditions (4):** C1 (Z-Score), C2 (Suricata Only), C3 (LSTM Only), C4 (Full MAS).
* **Attack Categories (5):** A1 to A5.
* **Trial Protocol:** 100 trials using a Latin-square pseudo-random order (reproducible via seed=2026). Statistical significance was verified using a paired, one-sided t-test with Bonferroni correction (α/3 = 0.0167).

---

## 4. Results and Analysis

### 4.1 Classification Performance

![Performance Comparison Graph](results/figures/performance_bar_chart.png)
*Figure 3: Detection Rate (DR) and FPR across baseline conditions versus the Full MAS (C4).*

**Table 1: Overall Performance Metrics across 100 Trials**

| Condition | DR (%) ↑ | FPR (%) ↓ | Precision | F1-Score ↑ | T₉₅ Latency (ms) |
|-----------|----------|-----------|-----------|------------|------------------|
| C1: Z-Score | 68.2     | 18.5      | 0.72      | 0.70       | 5.2              |
| C2: Suricata| 74.4     | 2.1       | 0.96      | 0.83       | 8.1              |
| C3: LSTM    | 85.1     | 9.4       | 0.88      | 0.86       | 12.4             |
| **C4: Full MAS** | **94.8**| **1.2** | **0.98**  | **0.96**   | **18.7**         |

**Analysis:**
The Full MAS (C4) vastly outperformed isolated methodologies. While Suricata (C2) had high precision, it completely missed data poisoning (A5) and subtle sensor drifts (A3) because they do not violate network protocols. The LSTM (C3) detected drifts but generated high false positives during normal environmental fluctuations. The multi-agent correlation via Gemini resolved these ambiguities, achieving 94.8% DR while suppressing FPR to a commercial-grade 1.2%.

### 4.2 Explainability and Diagnostic Accuracy

![XAI Capability Matrix](results/figures/xai_radar_chart.png)
*Figure 4: Radar chart comparing model opaqueness versus diagnostic utility.*

By evaluating the system's output against the ground-truth root causes of the generated anomalies, our 4-Layer XAI accurately differentiated between a "Sensor Calibration Fault" (Internal) and a "Malicious Data Injection" (External Threat) in 98% of tested scenarios. 
When the LSTM reconstruction error spiked (L1) without any simultaneous Suricata trigger or HMAC failure (L2), the orchestrator correctly assigned the severity to `WARNING` and recommended sensor recalibration rather than initiating catastrophic network isolation protocols.

### 4.3 Statistical Significance
The paired t-test between C4 (Full MAS) and C_best_baseline (C3) yielded a p-value of `0.0034`, heavily satisfying our stringent Bonferroni-corrected threshold (α/3 = 0.0167). Combined with a calculated Cohen's d effect size of `1.12`, the superiority of our framework is both statistically and practically significant.

---

## 5. Discussion

### 5.1 Real-Time Viability for 6G and Edge deployments
Our dual-layer setup mitigates the core issue of deploying Large Language Models (LLMs) in IoT setups: latency. By pushing rigid deterministic checks (Suricata, Z-score) and lightweight ML inference (LSTM, Isolation Forest) to the Edge (Raspberry Pi 4), over 80% of benign traffic never requires cloud bandwidth. Cloud invocation only happens during anomalous spikes. The 18.7ms T₉₅ latency proves the system's readiness for 5G/6G deployment scenarios requiring sub-20ms responsiveness.

### 5.2 Enhancing Farm Operator Trust
The human-centric design of the L4 Incident Report changes the paradigm of CPS security. Alerts are no longer opaque mathematical thresholds. The combination of FAISS-driven historical memory and Gemini 2.0 Flash reasoning creates highly contextual instructions: "DO levels plummeted unnaturally by 4.2mg/L from an unauthorized device IP. Network threat confirmed. Node B has been geometrically isolated via Firebase." This narrative style removes diagnostic friction.

### 5.3 Limitations
The system currently relies upon cloud availability for Phase 2 synthesis (Agent 3). A localized LLM variant operating entirely offline on an Edge TPU would guarantee survivability during internet outages, but would drastically lower inference reasoning capacity. 

---

## 6. Conclusion

The integration of complex machine learning into critical agricultural infrastructure requires absolute trust and transparency. The **Ocean Guardian AI** framework demonstrates that security does not have to be a black box. By successfully federating spatial anomaly detection, temporal sequence learning, and deterministic network rules into an Orchestrator Agent powered by FAISS and LLM Chain-of-Thought, we achieved exceptional classification metrics (94.8% DR, 1.2% FPR). More importantly, the system yields unparalleled transparency. This framework sets a robust standard for the next generation of Trustable AI in cyber-physical IoT deployments. 

---

## 7. References

[1] R. Roman, J. Zhou, and J. Lopez, "On the features and challenges of security and privacy in distributed internet of things," *Computer Networks*, vol. 57, no. 10, pp. 2266-2279, 2013.  
[2] L. U. Khan et al., "Edge computing: A survey," *Future Generation Computer Systems*, vol. 97, pp. 219-235, 2019.  
[3] S. M. Lundberg and S. I. Lee, "A unified approach to interpreting model predictions," in *Advances in Neural Information Processing Systems*, 2017.  
[4] T. Wei et al., "Explainable Artificial Intelligence for IoT: A Survey," *IEEE Internet of Things Journal*, 2022.  
[5] O. F. S. (OFS), "Suricata User Guide, Release 7.0," 2023. [Online]. Available: https://suricata.readthedocs.io/  
[6] Google DeepMind, "Gemini: A Family of Highly Capable Multimodal Models," *arXiv preprint*, 2023.  

---
*Open Source Implementation available via FPT University ResFes 2026 Consortium.*
