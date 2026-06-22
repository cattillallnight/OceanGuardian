# 🌊 Ocean Guardian AI

> **Multi-Agent System for IoT Aquaculture Security**  
> PacketPhantom Team · ResFes 2026 · IT Sub-committee

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688?style=flat&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Gemini](https://img.shields.io/badge/Gemini-2.0_Flash-4285F4?style=flat&logo=google&logoColor=white)](https://ai.google.dev)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## 📖 Tổng quan

**Ocean Guardian AI** là hệ thống bảo mật IoT đa tác tử (Multi-Agent System) được thiết kế đặc biệt cho ngành nuôi trồng thủy sản Việt Nam. Hệ thống phát hiện các cuộc tấn công mạng nhắm vào thiết bị cảm biến ao nuôi theo thời gian thực, kết hợp phân tích XAI (Explainable AI) và tổng hợp sự kiện sử dụng mô hình Gemini 2.0 Flash.

### Vấn đề cần giải quyết

Các hệ thống nuôi trồng thủy sản thông minh hiện đại sử dụng hàng nghìn thiết bị IoT (cảm biến DO, pH, nhiệt độ, độ mặn) kết nối qua giao thức MQTT. Những thiết bị này dễ bị tấn công:

- **Giả mạo dữ liệu** khiến hệ thống đưa ra quyết định sai (cho ăn sai liều, bơm oxy sai thời điểm).
- **Thiết bị lạ** kết nối vào hệ thống thu thập dữ liệu trái phép.
- **Tấn công replay** tái sử dụng gói tin hợp lệ để qua mặt hệ thống xác thực.

→ Hậu quả kinh tế: thiệt hại hàng tỷ đồng/năm tại các ao nuôi quy mô lớn.

---

## 🎯 Mục tiêu nghiên cứu (RO1–RO4)

| # | Mục tiêu | Chỉ số đánh giá |
|---|-----------|-----------------|
| **RO1** | Xây dựng bộ phân loại tấn công MQTT A1–A5 cho nuôi trồng thủy sản | 5 loại tấn công được định nghĩa và triển khai |
| **RO2** | Phát hiện bất thường lai (IF + LSTM + Suricata) trên Raspberry Pi 4 | T₉₅ < 20s, DR ≥ 92%, FPR ≤ 5% |
| **RO3** | Tổng hợp sự kiện đa nguồn bằng Gemini 2.0 Flash CoT | Độ chính xác phân loại ≥ 90% |
| **RO4** | Kiểm định thống kê (n=100, Latin-square, t-test Bonferroni) | p < α/3 = 0.0167, Cohen's d > 0.8 |

---

## ⚔️ Phân loại tấn công (A1–A5)

| ID | Tên | Cơ chế | Phát hiện bởi |
|----|-----|--------|---------------|
| **A1** | MQTT Injection | Thiết bị giả mạo gửi payload với HMAC sai | HMAC Verifier + Suricata SID 9001 |
| **A2** | Replay Attack | Tái sử dụng gói tin hợp lệ (seq trùng / timestamp cũ > 1h) | Suricata SID 9002 + seq check |
| **A3** | Sensor Drift | Drift pH tăng dần +0.12/reading trong 6h | LSTM reconstruction error tích lũy |
| **A4** | Unauthorised Device | MAC address không trong whitelist subscribe tất cả topic | MAC whitelist + Suricata SID 9003 |
| **A5** | Data Poisoning | DO giảm dần −0.35/reading, thao túng dữ liệu lâu dài | Isolation Forest + LSTM temporal |

---

## 🏗️ Kiến trúc hệ thống

```
┌─────────────────────────────────────────────────────────────┐
│                        IoT Layer                            │
│   ESP32 Nodes ──HMAC-SHA256──► MQTT Broker (Mosquitto 2.x) │
│   (DO · pH · Temp · Salinity)         TLS 1.3 · QoS 1      │
└──────────────────────────┬──────────────────────────────────┘
                           │ MQTT Subscribe
┌──────────────────────────▼──────────────────────────────────┐
│                  Edge Layer (Raspberry Pi 4)                │
│                                                             │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐ │
│  │ Isolation    │ │ LSTM         │ │ Suricata 7.0         │ │
│  │ Forest       │ │ Autoencoder  │ │ (9 MQTT rules)       │ │
│  │ + SHAP       │ │ + Attention  │ │ EVE-JSON output      │ │
│  └──────────────┘ └──────────────┘ └──────────────────────┘ │
│  ┌──────────────┐ ┌──────────────┐                          │
│  │ HMAC-SHA256  │ │ Z-score      │  ← Baseline C1          │
│  │ Verifier     │ │ Detector     │                          │
│  └──────────────┘ └──────────────┘                          │
└──────────────────────────┬──────────────────────────────────┘
                           │ EdgeResult (JSON)
┌──────────────────────────▼──────────────────────────────────┐
│              Cloud MAS Layer (Google Cloud Run)             │
│                                                             │
│  Phase 1 — Parallel:                                        │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐ │
│  │ Sensor Agent │ │ Network      │ │ Log Analysis         │ │
│  │ (IF + LSTM)  │ │ Agent        │ │ Agent                │ │
│  └──────────────┘ └──────────────┘ └──────────────────────┘ │
│  ┌──────────────┐                                            │
│  │ Vector Query │  ← FAISS k-NN cosine similarity           │
│  └──────────────┘                                            │
│                                                             │
│  Phase 2 — Sequential:                                      │
│  ┌────────────────────────────────────────────────────────┐ │
│  │  Gemini Orchestrator (gemini-2.0-flash)                │ │
│  │  4-step Chain-of-Thought reasoning + FAISS memory      │ │
│  └────────────────────────────┬───────────────────────────┘ │
│  ┌────────────────────────────▼───────────────────────────┐ │
│  │  Response Agent                                        │ │
│  │  FCM push · Firebase RTDB isolation · PDF report       │ │
│  └────────────────────────────────────────────────────────┘ │
└──────────────────────────┬──────────────────────────────────┘
                           │ WebSocket (real-time)
┌──────────────────────────▼──────────────────────────────────┐
│                   Monitoring Layer                          │
│   Web Dashboard (4 tabs)        Mobile App (Flutter)        │
│   SHAP · XAI · Metrics · Arch   FCM alerts · Operator UI   │
└─────────────────────────────────────────────────────────────┘
```

---

## 📁 Cấu trúc dự án

```
OceanGuardianAI/
│
├── config.py                    # Cấu hình tập trung (threshold, paths, seeds)
├── run.py                       # Entry point — khởi chạy server
├── test_full_pipeline.py        # Test end-to-end toàn bộ pipeline
├── requirements.txt
├── .env / .env.example
│
├── simulator/
│   ├── sensor_simulator.py      # Giả lập ESP32: DO, pH, Temp, Sal + HMAC-SHA256
│   └── attack_injector.py       # Inject A1–A5 theo đặc tả
│
├── edge/
│   └── detection/
│       ├── edge_pipeline.py     # Coordinator: điều phối tất cả 4 phương pháp phát hiện
│       ├── isolation_forest.py  # IF (n=100) + SHAP TreeExplainer
│       ├── lstm_detector.py     # LSTM Autoencoder (window=30) + Bahdanau Attention
│       └── suricata_parser.py   # Suricata 7.0 EVE-JSON, 9 custom MQTT rules
│
├── cloud/
│   ├── graph.py                 # LangGraph-style DAG: TypedDict state + 5 agent nodes
│   │                            # VectorMemory (FAISS cosine k-NN), IncidentReport dataclass
│   └── api.py                   # FastAPI: REST + WebSocket, NumPy-safe JSON encoder
│
├── experiment/
│   ├── __init__.py
│   ├── controller.py            # 100-trial Latin-square experiment runner, CSV export
│   └── metrics.py               # DR, FPR, F1, T₉₅, paired t-test, Cohen's d
│
├── data/
│   └── results/                 # CSV kết quả thực nghiệm (tự tạo khi chạy)
│
└── dashboard/
    ├── index.html               # 4-tab dashboard: Monitor / Experiment / Metrics / Arch
    ├── css/style.css            # Dark ocean theme, glassmorphism, micro-animations
    └── js/app.js                # WebSocket client, SHAP chart, metrics renderer
```

---

## 🚀 Hướng dẫn cài đặt & chạy

### Yêu cầu

- Python 3.10+
- pip packages: xem `requirements.txt`
- (Tùy chọn) Gemini API key để dùng CoT thật

### Cài đặt

```bash
# Clone / vào thư mục dự án
cd OceanGuardianAI

# Cài dependencies
pip install -r requirements.txt

# Tạo file .env từ template
cp .env.example .env
# Chỉnh sửa .env nếu cần:
# GEMINI_API_KEY=your_key_here
# GEMINI_MODE=live   # hoặc 'mock' (mặc định)
```

### Chạy server

```bash
# Chạy server (mặc định port 8001)
python run.py --port 8001

# Mở browser tại:
# Dashboard  →  http://localhost:8001
# API Docs   →  http://localhost:8001/docs
# WebSocket  →  ws://localhost:8001/ws
```

### Chạy thực nghiệm

```bash
# Từ dashboard: vào tab "🧪 Experiment Lab" → click "Run Controlled Experiment"

# Hoặc từ CLI (nhanh hơn, không cần server):
python -m experiment.controller --reps 5 --conditions C1 C2 C3 C4 --attacks A1 A2 A3 A4 A5

# Chỉ test nhanh (không chạy C4 full MAS):
python -m experiment.controller --reps 3 --no-mas
```

### Kiểm tra hệ thống

```bash
python test_full_pipeline.py
```

---

## 🤖 Chi tiết 5-Agent Pipeline

### State Graph (LangGraph pattern)

```python
MASState(TypedDict):
    raw_payload     # Dữ liệu cảm biến gốc
    edge_result     # Kết quả phát hiện từ edge (IF + LSTM + Suricata + HMAC)
    sensor_if       # Isolation Forest output
    sensor_lstm     # LSTM output
    network_ev      # Suricata / network output
    log_ev          # Log analysis output
    vector_context  # FAISS k-NN: 3 incident tương tự nhất
    incident        # IncidentReport (synthesis của Gemini)
    actions         # Hành động của Response Agent
    pipeline_ms     # End-to-end latency
```

### 4-step Chain-of-Thought (Gemini Orchestrator)

```
1) EVIDENCE ENUMERATION
   Liệt kê số luồng bất thường, các phương pháp đã kích hoạt, SHAP feature quan trọng nhất.

2) CROSS-DOMAIN CORRELATION
   Đánh giá sự hội tụ giữa các nguồn độc lập (sensor ML + network IDS + log).
   Nhiều luồng hội tụ → độ tin cậy tăng đáng kể.

3) SEVERITY JUSTIFICATION
   Gán mức độ: INFO / WARNING / CRITICAL / ATTACK_CONFIRMED
   Quy tắc: ≥2 luồng hội tụ → ATTACK_CONFIRMED.

4) RECOMMENDED ACTION
   Hành động cụ thể cho operator: cô lập thiết bị, kiểm tra vật lý, liên hệ hỗ trợ kỹ thuật.
```

---

## 📊 Thiết kế thực nghiệm

### Factorial Design

| Yếu tố | Mức | Giá trị |
|--------|-----|---------|
| Condition | 4 | C1=ZScore, C2=Suricata, C3=LSTM, C4=Full MAS |
| Attack category | 5 | A1, A2, A3, A4, A5 |
| Replications | 5 | rep 0–4 |
| **Tổng số trials** | **100** | 4 × 5 × 5 |

Thứ tự trial: **Latin-square pseudo-random** (seed=2026 — reproducible).

### Metrics

| Metric | Công thức | Mục tiêu |
|--------|-----------|----------|
| DR (Detection Rate) | TP / (TP + FN) | ≥ 92% |
| FPR | FP / (FP + TN) | ≤ 5% |
| F1-score | 2·P·R / (P+R) | ≥ 0.90 |
| T₉₅ (latency 95th pct) | np.percentile(lats, 95) | < 20s |

### Kiểm định thống kê

- **Kiểm định**: Paired one-sided t-test (Wilcoxon nếu không chuẩn)
- **Hiệu chỉnh**: Bonferroni (α/3 = 0.0167 cho 3 phép so sánh C4 vs C1/C2/C3)
- **Effect size**: Cohen's d (> 0.8 = large effect)
- **Giả thuyết H₁**: DR(C4) > DR(C_best_baseline), p < 0.0167

---

## 🔌 API Reference

| Method | Endpoint | Mô tả |
|--------|----------|-------|
| GET | `/health` | Kiểm tra trạng thái hệ thống |
| GET | `/stats` | Thống kê tổng hợp |
| GET | `/incidents?limit=N` | Lịch sử incident |
| GET | `/readings?limit=N` | Readings gần nhất |
| POST | `/analyse` | Phân tích 1 reading qua full MAS |
| POST | `/inject-attack` | Inject tấn công giả lập (A1–A5) |
| POST | `/simulate-normal` | Sinh readings bình thường |
| POST | `/experiment/run` | Chạy controlled experiment |
| GET | `/experiment/results` | Kết quả thực nghiệm mới nhất |
| WS | `/ws` | WebSocket real-time stream |

Xem đầy đủ tại: `http://localhost:8001/docs`

---

## 🖥️ Dashboard

Dashboard gồm **4 tab**:

### 📡 Live Monitor
- Thống kê real-time: Readings, Attacks Confirmed, Avg Latency, T₉₅
- **Attack Simulator**: Click A1–A5 để inject tấn công, xem kết quả ngay lập tức
- **Live Sensor Readings**: Grid cập nhật từng pond node
- **Latest Incident Report (XAI)**: Severity badge + Gemini CoT 4 bước + SHAP chart + audit hash
- **5-Agent Pipeline**: Animation hiển thị trạng thái từng agent

### 🧪 Experiment Lab
- Cấu hình: chọn conditions (C1–C4), attacks (A1–A5), số reps
- Thông tin thiết kế: Latin-square, Bonferroni α
- Chạy 100-trial experiment bằng 1 click → tự chuyển sang tab Metrics

### 📊 Metrics & Results
- Bảng so sánh 4 baselines: DR%, FPR%, Precision, Recall, F1, T₉₅
- Bảng per-attack performance (C4)
- Statistical significance tests (t-test + Cohen's d)
- DR bar chart trực quan

### 🏗️ Architecture
- Sơ đồ 4 layer: IoT → Edge → Cloud MAS → Monitoring
- Research Objectives RO1–RO4 tương ứng

---

## ⚙️ Cấu hình (config.py)

```python
# Ngưỡng phát hiện
ZSCORE_THRESHOLD  = 3.0       # Z-score ngoài 3σ → bất thường
IF_CONTAMINATION  = 0.05      # Isolation Forest: 5% contamination
LSTM_THRESHOLD    = 0.08      # LSTM: reconstruction error > 0.08
LSTM_WINDOW_SIZE  = 30        # Cửa sổ thời gian LSTM (30 timesteps)
REPLAY_MAX_AGE_SEC = 3600     # Replay: timestamp cũ hơn 1h → alert

# Thiết kế thực nghiệm
N_REPS           = 5          # 5 replications per cell
ALPHA            = 0.05       # Significance level
BONFERRONI_ALPHA = 0.0167     # α/3 (3 pairwise comparisons)
```

---

## 🔮 Roadmap

- [ ] **MQTT broker thật**: Kết nối Mosquitto 2.x, test với thiết bị ESP32 vật lý
- [ ] **LSTM training thật**: Train trên dataset USGS aquaculture time-series
- [ ] **Gemini live mode**: Thêm `GEMINI_API_KEY`, đổi `GEMINI_MODE=live`
- [ ] **FAISS thật**: Thay `VectorMemory` bằng `faiss.IndexHNSWFlat` (768-dim embeddings)
- [ ] **Firebase RTDB**: Triển khai device isolation thật khi ATTACK_CONFIRMED
- [ ] **Flutter mobile**: FCM push notifications cho farm operator
- [ ] **Docker Compose**: Container hóa toàn bộ (MQTT + Backend + Edge)
- [ ] **Google Cloud Run**: Production deployment

---

## 👥 Nhóm thực hiện

**PacketPhantom** — IT Security Research Team  
ResFes 2026, FPT University

---

## 📄 License

MIT License — Xem [LICENSE](LICENSE) để biết chi tiết.

---

*🌊 Bảo vệ ao nuôi Việt Nam bằng trí tuệ nhân tạo đa tác tử.*
