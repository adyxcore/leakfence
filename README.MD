<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0f2027,50:203a43,100:2c5364&height=230&section=header&text=LeakFence%20FlowGuard&fontSize=54&fontColor=ffffff&animation=fadeIn&fontAlignY=38&desc=The%20security%20gateway%20between%20people%20and%20AI&descAlignY=60&descSize=18" width="100%" />

<a href="https://github.com/adyxcore/leakfence">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&pause=1200&color=00E5A8&center=true&vCenter=true&width=640&lines=Who+is+asking%3F+%E2%86%92+Identity;What+is+inside%3F+%E2%86%92+Detector+%2B+Doc+Scanner;Is+it+allowed%3F+%E2%86%92+Policy+Engine;Which+tools%3F+%E2%86%92+Capability+Broker;What+happened%3F+%E2%86%92+Audit+Log" alt="typing animation" />
</a>

<br/>

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-51%20Passing-2ea44f?style=for-the-badge&logo=pytest&logoColor=white)
![Data](https://img.shields.io/badge/Data-Synthetic%20Only-ff8c00?style=for-the-badge)
![Hackathon](https://img.shields.io/badge/Hackathon-Prototype-8A2BE2?style=for-the-badge)

**[🚀 Quick Start](#-quick-start)** &nbsp;•&nbsp; **[🧭 Architecture](#-how-a-request-flows)** &nbsp;•&nbsp; **[🧩 Modules](#-the-six-layers)** &nbsp;•&nbsp; **[🧪 Tests](#-tests)** &nbsp;•&nbsp; **[🗺️ Roadmap](#%EF%B8%8F-roadmap)**

</div>

<br/>

## 😱 The Problem

<table>
<tr>
<td width="33%" align="center">

### 🔑
**Secrets in prompts**

People paste API keys and card numbers into AI chats without thinking.

</td>
<td width="33%" align="center">

### 📄
**Leaky documents**

Uploaded files carry sensitive data the user never noticed.

</td>
<td width="33%" align="center">

### 🛠️
**Over-powered AI**

Models get tool access they don't need, and nobody records it.

</td>
</tr>
</table>

## 🛡️ The Solution

**LeakFence FlowGuard** is a gateway every request passes through *before* it reaches a model. It checks **who** is asking, **what** the content contains, **which tools** the AI may use, and logs **everything**.

> 🧪 **Synthetic-data-only.** This is a hackathon prototype. It runs on a mock model with fake data, so it needs no API keys.

<br/>

## 🧭 How a Request Flows

```mermaid
flowchart LR
    U(["👤 User<br/>chat / upload"]) --> I["🪪 Identity"]
    I --> D["🔍 Detector<br/>+ Doc Scanner"]
    D --> P{"📜 Policy"}
    P -->|"✅ allow / redact"| C["🔑 Capability<br/>Broker"]
    P -->|"⛔ block"| X["🚫 Blocked"]
    C --> M["🤖 Mock Model"]
    M --> R(["📤 Response"])
    X --> A[("🧾 Audit Log")]
    R --> A

    style U fill:#203a43,color:#fff,stroke:#00e5a8
    style R fill:#203a43,color:#fff,stroke:#00e5a8
    style P fill:#8A2BE2,color:#fff,stroke:#fff
    style X fill:#c0392b,color:#fff,stroke:#fff
    style A fill:#2c5364,color:#fff,stroke:#00e5a8
```

<br/>

## 🖥️ See It In Action

> 📸 **Add a screenshot of your dashboard here:**
> 
> `![Dashboard](docs/dashboard.png)`

An *illustrative* run (synthetic data):

```text
▶ REQUEST   user=analyst-01   "Summarise this config: key=sk-FAKE-1234..."

  🪪 identity ........ OK     analyst-01
  🔍 detector ........ HIT    api_key (1 finding)
  📜 policy .......... BLOCK  secrets may not reach the model
  🧾 audit ........... LOGGED

◀ RESULT    ⛔ blocked before reaching the model
```

<br/>

## 🧩 The Six Layers

| | Layer | File | What it does |
|:-:|-------|------|--------------|
| 🪪 | **Identity** | `app/identity.py` | Establishes who is making the request |
| 🔍 | **Detector** | `app/detector.py` | Finds sensitive data in prompts: API keys, payment details |
| 📄 | **Document Scanner** | `app/doc_scanner.py` `app/documents.py` | Inspects and extracts content from uploads |
| 📜 | **Policy** | `app/policy.py` | Decides: allow, redact or block |
| 🔑 | **Capability Broker** | `app/capability_broker.py` | Authorises which tools the AI may use |
| 🧾 | **Audit** | `app/audit.py` | Records every decision |

**Plus:** 🚪 `gateway.py` orchestrates it all · 🤖 `mock_model.py` is the stand-in model · 📐 `schemas.py` holds the request/response types · 🌐 `main.py` + `static/index.html` serve the API and dashboard.

<br/>

## 🚀 Quick Start

```bash
# 1. Clone
git clone https://github.com/adyxcore/leakfence.git
cd leakfence

# 2. Virtual environment
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS / Linux

# 3. Install
python -m pip install -r requirements.txt

# 4. Run
python -m uvicorn app.main:app --reload
```

Then open:

| 🔗 Link | What you get |
|---------|--------------|
| **[localhost:8000/ui](http://127.0.0.1:8000/ui)** | 🖥️ Interactive dashboard (also `/dashboard`) |
| **[localhost:8000/docs](http://127.0.0.1:8000/docs)** | 📘 Swagger API explorer |
| **[localhost:8000](http://127.0.0.1:8000/)** | ❤️ Health check |

<br/>

## 🧪 Tests

```bash
python -m pytest
```

```text
tests\test_api_key_detection.py ............. 
tests\test_detector.py ......
tests\test_gateway.py .................
tests\test_payment_and_uploads.py ...............

========================= 51 passed =========================
```

<details>
<summary><b>📋 What the suites cover</b></summary>

<br/>

| Suite | Covers |
|-------|--------|
| `test_api_key_detection.py` | API key detection |
| `test_detector.py` | Core detector behavior |
| `test_gateway.py` | End-to-end gateway flows |
| `test_payment_and_uploads.py` | Payment data and document uploads |

</details>

<details>
<summary><b>📁 Project structure</b></summary>

<br/>

```text
leakfence/
├── app/
│   ├── static/index.html      # dashboard UI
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

</details>

<br/>

## 🛠️ Tech Stack

<div align="center">

![Python](https://img.shields.io/badge/-Python-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![Uvicorn](https://img.shields.io/badge/-Uvicorn-499848?style=flat-square)
![Pydantic](https://img.shields.io/badge/-Pydantic-E92063?style=flat-square&logo=pydantic&logoColor=white)
![openpyxl](https://img.shields.io/badge/-openpyxl-217346?style=flat-square&logo=microsoftexcel&logoColor=white)
![pytest](https://img.shields.io/badge/-pytest-0A9EDC?style=flat-square&logo=pytest&logoColor=white)
![HTML](https://img.shields.io/badge/-HTML%20Dashboard-E34F26?style=flat-square&logo=html5&logoColor=white)

</div>

<br/>

## 🗺️ Roadmap

- [x] Identity, detector, policy, capability broker and audit layers
- [x] Document upload scanning
- [x] Interactive dashboard
- [x] 51-test suite
- [ ] Real model provider behind the gateway
- [ ] Persistent audit storage
- [ ] More document formats
- [ ] Policy editor in the dashboard

<br/>

<div align="center">

### 👨‍💻 Built by **Aditya** · [@adyxcore](https://github.com/adyxcore)

⭐ **Star the repo if you like it!** ⭐

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:2c5364,100:0f2027&height=100&section=footer" width="100%" />

</div>