<h1 align="center">🛡️ LeakFence FlowGuard</h1>

<p align="center">
  <b>An AI security gateway that sits between people and models.</b><br>
  Identity · Policy · Tool Authorisation · Audit Logging
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.x-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FastAPI-API-009688?style=flat-square&logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/Tests-51%20passing-brightgreen?style=flat-square" />
  <img src="https://img.shields.io/badge/Data-Synthetic%20only-orange?style=flat-square" />
  <img src="https://img.shields.io/badge/Status-Hackathon%20Prototype-blueviolet?style=flat-square" />
</p>

<p align="center">
  <a href="#-the-idea">Idea</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-modules">Modules</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-endpoints">Endpoints</a> •
  <a href="#-tests">Tests</a>
</p>

---

## 💡 The Idea

People paste secrets into AI chats. Uploaded documents carry hidden sensitive data. AI tools get more access than they need.

**LeakFence FlowGuard** is a gateway that every request passes through *before* it reaches a model. It checks **who** is asking, **what** the content contains, **which tools** the AI may use, and records **everything** in an audit log.

> ⚠️ **Synthetic-data-only.** This is a hackathon prototype. It uses a mock model and fake data. It is not production-ready.

---

## 🧭 Architecture

```mermaid
flowchart LR
    U[👤 User / Upload] --> I[🪪 Identity]
    I --> D[🔍 Detector<br/>+ Document Scanner]
    D --> P{📜 Policy}
    P -->|allowed / redacted| C[🔑 Capability Broker]
    P -->|blocked| X[⛔ Block Response]
    C --> M[🤖 Mock Model]
    M --> R[📤 Response]
    X --> A[(🧾 Audit Log)]
    R --> A
```

Every decision, whether allowed or blocked, ends up in the audit log.

---

## 🧩 Modules

| Module | File | Role |
|--------|------|------|
| 🪪 **Identity** | `app/identity.py` | Establishes who is making the request |
| 🔍 **Detector** | `app/detector.py` | Finds sensitive data in prompts, such as API keys and payment details |
| 📄 **Document Scanner** | `app/doc_scanner.py` · `app/documents.py` | Inspects and extracts content from uploaded documents |
| 📜 **Policy** | `app/policy.py` | Decides what is allowed, redacted or blocked |
| 🔑 **Capability Broker** | `app/capability_broker.py` | Authorises which tools the AI may use |
| 🚪 **Gateway** | `app/gateway.py` | Orchestrates chat and upload flows through all of the above |
| 🧾 **Audit** | `app/audit.py` | Logs every decision |
| 🤖 **Mock Model** | `app/mock_model.py` | Stand-in model so the demo needs no API keys |
| 📐 **Schemas** | `app/schemas.py` | Request and response models |
| 🌐 **API + Dashboard** | `app/main.py` · `app/static/index.html` | FastAPI app and the interactive demo UI |

---

## 🚀 Quick Start

### 1. Clone

```bash
git clone https://github.com/adyxcore/leakfence.git
cd leakfence
```

### 2. Create a virtual environment

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate
```

### 3. Install

```bash
python -m pip install -r requirements.txt
```

### 4. Run

```bash
python -m uvicorn app.main:app --reload
```

### 5. Open

| URL | What you get |
|-----|--------------|
| http://127.0.0.1:8000/ui | 🖥️ Interactive dashboard (also at `/dashboard`) |
| http://127.0.0.1:8000/docs | 📘 Swagger API explorer |
| http://127.0.0.1:8000/ | ❤️ Health check |

---

## 🔌 Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Health check (`{"status":"ok","service":"LeakFence FlowGuard"}`) |
| `GET` | `/ui` · `/dashboard` | Interactive visual dashboard for demonstrations |
| `GET` | `/docs` | Swagger UI listing every route, including the `ops` group |

The chat and upload endpoints are documented live at `/docs`.

---

## 🧪 Tests

```bash
python -m pytest
```

**51 tests**, all passing, across four suites:

| Suite | Covers |
|-------|--------|
| `test_api_key_detection.py` | API key detection |
| `test_detector.py` | Core detector behavior |
| `test_gateway.py` | End-to-end gateway flows |
| `test_payment_and_uploads.py` | Payment data and document uploads |

---

## 📁 Project Structure

```text
leakfence/
├── app/
│   ├── static/
│   │   └── index.html          # dashboard UI
│   ├── audit.py
│   ├── capability_broker.py
│   ├── detector.py
│   ├── doc_scanner.py
│   ├── documents.py
│   ├── gateway.py
│   ├── identity.py
│   ├── main.py
│   ├── mock_model.py
│   ├── policy.py
│   └── schemas.py
├── tests/
├── requirements.txt
└── README.md
```

---

## 🛠️ Tech Stack

| | |
|---|---|
| **Language** | Python |
| **API** | FastAPI + Uvicorn |
| **Document parsing** | openpyxl (spreadsheets) |
| **Testing** | pytest, httpx |

---

## 🔮 Roadmap

- [ ] Connect a real model provider behind the gateway
- [ ] Persistent audit storage
- [ ] More document formats
- [ ] Role-based policy editor in the dashboard

---

## 👨‍💻 Author

**Aditya** · [@adyxcore](https://github.com/adyxcore)

<p align="center"><sub>Built as a hackathon prototype. Synthetic data only.</sub></p>