# Hybrid Privacy Router

Локальний OpenAI-сумісний шлюз маршрутизації LLM-запитів, який аналізує вхідні повідомлення на наявність технічних секретів і персональних даних (PII) до відправлення у хмарні API та забезпечує сувору політику **Fail-Closed**.

> Повна архітектура, схема БД, API-контракти й поетапний план описані у [docs/TECH_SPEC.md](docs/TECH_SPEC.md).

---

## Можливості та статус реалізації

Проєкт реалізується поетапно згідно з [технічним завданням](docs/TECH_SPEC.md):

| Етап | Статус | Зміст |
|---|---|---|
| **Фаза 1: Core Gateway & Layer 1** | ✅ Реалізовано | `FastAPI` шлюз, `SQLite` WAL + автоініціалізація системних політик, детермінований шар детекції (Regex + контрольні суми + Shannon Entropy), `PolicyEngine`, Fail-Closed оркестратор, адаптери `vLLM` і `OpenAI`, non-streaming `POST /v1/chat/completions`, `GET /v1/models`, `GET /health`, мінімальний чат у `Streamlit`. |
| **Фаза 2: Multilingual NER, Vault & Streaming** | 🔜 Заплановано | `GLiNER` ONNX (CPU) із чанкінгом, `SpanResolver`, зашифрований сесійний Vault + TTL, `SPLIT_EXECUTION` (non-streaming та SSE `StreamingDeanonymizer`), Session Tainting (`STICKY_LOCAL` / `SANITIZE_HISTORY`), `POST /api/v1/inspect`, Live Inspector із Diff. |
| **Фаза 3: Policy Manager, Dashboard & Semantic Layer** | 🔜 Заплановано | CRUD `/api/v1/policies*` із live-тестуванням, `/api/v1/logs*` (експорт CSV/JSON), `/api/v1/stats`, опційний Layer 3 через `vLLM`, вкладки Policy Manager, Dashboard (`Plotly`) та Audit Logs у `Streamlit`. |
| **Фаза 4: Eval, Hardening & Packaging** | 🔜 Заплановано | Датасет і скрипт бенчмарку (`eval/`), `tests/security/`, `Dockerfile` + `docker-compose.yml`, GitHub Actions CI. |

---

## Архітектура та інваріанти безпеки

```mermaid
flowchart LR
    UI["Client / Streamlit UI"] -->|"HTTP (ui/api_client.py)"| GW["FastAPI Gateway"]
    GW --> L1["Layer 1: Regex + Checksums + Entropy"]
    L1 --> PE["Policy Engine (SQLite Policies)"]
    PE -->|"PUBLIC"| CLOUD["Cloud Provider (OpenAI)"]
    PE -->|"RESTRICTED / INTERNAL (Phase 1) / force_local"| VLLM["Local vLLM"]
    CLOUD -.->|"Optional fallback (if enabled)"| VLLM
    VLLM -.->|"Unavailable"| BLOCK["HTTP 503 PRIVACY_BLOCK_LOCAL_UNAVAILABLE"]
```

Ключові гарантії безпеки:

1. **Fail-Closed:** при збої класифікатора або недоступності локального `vLLM` для `RESTRICTED`-запитів система **ніколи** не виконує fallback у хмарний API — повертається `HTTP 503` із кодом `PRIVACY_BLOCK_LOCAL_UNAVAILABLE`.
2. **Zero Secret Leakage:** структуроване JSON-логування (`app/core/logging.py`) фільтрує та маскує заборонені поля (`prompt`, `content`, `messages`, `encrypted_value`, `api_key`, `secret`, `password`, тощо) й патерни секретів; таблиці `requests_log` і `pii_detections` зберігають лише метадані без сирого вмісту.
3. **Захист від ReDoS:** усі регулярні вирази виконуються через бібліотеку `regex` із таймаутом `timeout=0.05` (50 мс), а кастомні патерни обмежені довжиною 256 символів.
4. **Консервативна маршрутизація PII у Фазі 1:** до появи Vault-псевдонімізатора (Фаза 2) сутності рівня `INTERNAL` (`EMAIL`, `PHONE`, `IP_ADDRESS`) позначаються як `risk_level=INTERNAL` для аудиту, але маршрутизуються локально (`LOCAL_ONLY`), щоб PII не потрапляли у хмару в незамаскованому вигляді.
5. **Fail-Fast валідація ключів:** на старті `FastAPI` перевіряє валідність `VAULT_ENCRYPTION_KEY` (ключ `Fernet`) та довжину `VAULT_HMAC_KEY` (щонайменше 32 символи).
6. **Єдина межа запису (Single Write Boundary):** вебінтерфейс `Streamlit` взаємодіє виключно з `FastAPI` через `ui/api_client.py` і не має прямого доступу до `SQLite` чи LLM-провайдерів.
7. **Обмеження розміру запиту:** pure ASGI middleware `MaxBodySizeMiddleware` відхиляє тіла понад `MAX_REQUEST_BODY_BYTES` (512 КБ за замовчуванням) із кодом `HTTP 413 PAYLOAD_TOO_LARGE`.

---

## Детекція Layer 1

- **Секрети та критичні ідентифікатори (`RESTRICTED` → `LOCAL_ONLY`):**
  - API-ключі й токени: OpenAI (`sk-...`), AWS (`AKIA...` / `ASIA...`), GitHub (`ghp_...`, `github_pat_...`), Stripe live (`sk_live_...`, `rk_live_...`), Slack (`xox[baprs]-...`), JWT (`eyJ...`).
  - Приватні ключі (`-----BEGIN ... PRIVATE KEY-----`).
  - Облікові дані у URI підключень (`postgres://`, `mongodb+srv://`, `redis://`, `mysql://`, `amqp://`).
  - Фінансові та українські державні ідентифікатори з перевіркою контрольних сум: платіжні картки (алгоритм Луна), IBAN (включно з 29-символьним `UA`, mod-97), РНОКПП / ІПН (10 цифр + контрольна сума + контекст), ЄДРПОУ (8 цифр із контекстними маркерами).
  - Високоентропійні токени (`HIGH_ENTROPY_SECRET`): Shannon Entropy (`H >= 4.2` для base64-подібних та `H >= 3.3` для hex довжиною від 20 символів) за наявності контекстного ключа поруч (`token`, `secret`, `key`, `auth`, `password`, `bearer`, `credential`) з виключенням UUIDv4, 40-символьних git SHA-1 та типових URL/шляхів.
- **Структуровані PII (`INTERNAL` → `LOCAL_ONLY` у Фазі 1, `SPLIT_EXECUTION` з Фази 2):**
  - Email, IPv4/IPv6, телефонні номери (включно з українськими форматами `+380...` та `0XX...`).
- **Користувацькі правила з БД (`policies`):** `CUSTOM_REGEX` і `KEYWORD_LIST` із захистом від ReDoS.

---

## Технологічний стек

- **Runtime та залежності:** Python 3.11+ (цільова версія в `.python-version`: `3.12`), [`uv`](https://docs.astral.sh/uv/)
- **Backend:** FastAPI, Pydantic v2, `pydantic-settings`, `uvicorn`, `httpx`
- **Детекція:** `regex` (з таймаутом)
- **Сховище та криптографія:** SQLite у режимі WAL (`aiosqlite`), `cryptography` (`Fernet`, `HMAC-SHA256`)
- **UI:** Streamlit
- **Тестування та якість коду:** `pytest`, `pytest-asyncio`, `respx`, `ruff`

---

## Швидкий старт

### Передумови

- Встановлений Python 3.11+ та `uv`.
- Локальний OpenAI-сумісний сервер `vLLM` (за замовчуванням `http://localhost:8001/v1`) для локальних маршрутів.
- Ключ хмарного OpenAI-сумісного API (`CLOUD_API_KEY`) для маршруту `CLOUD_DIRECT`.

### 1. Встановлення залежностей

```bash
uv sync
```

### 2. Налаштування `.env`

Скопіюйте шаблон [`.env.example`](.env.example) у `.env`:

**PowerShell (Windows):**
```powershell
Copy-Item .env.example .env
```

**Bash (Linux/macOS):**
```bash
cp .env.example .env
```

Згенеруйте криптографічні ключі для Vault (без валідних ключів `FastAPI` не запуститься):

```bash
uv run python -c "from cryptography.fernet import Fernet; import secrets; print('VAULT_ENCRYPTION_KEY=' + Fernet.generate_key().decode()); print('VAULT_HMAC_KEY=' + secrets.token_hex(32))"
```

Вставте згенеровані значення у `.env` і за потреби оновіть `VLLM_BASE_URL`, `VLLM_MODEL`, `CLOUD_API_KEY`, `CLOUD_MODEL`.

### 3. Запуск FastAPI-шлюзу

```bash
uv run uvicorn app.main:get_app --factory --host 127.0.0.1 --port 8000
```

За замовчуванням БД SQLite створюється автоматично за шляхом `SQLITE_DB_PATH` (`./data/privacy_router.db`) із режимом WAL та системними політиками.

### 4. Запуск Streamlit UI (в окремому терміналі)

```bash
uv run streamlit run ui/streamlit_app.py --server.address 127.0.0.1
```

Якщо бекенд працює на іншій адресі, передайте змінну оточення `ROUTER_API_URL` (за замовчуванням `http://127.0.0.1:8000`) або змініть адресу у бічній панелі UI.

---

## API-ендпоінти (Фаза 1)

| Метод | Шлях | Опис |
|---|---|---|
| `POST` | `/v1/chat/completions` | OpenAI-сумісний endpoint маршрутизації (`stream=false`; `stream=true` у Фазі 1 повертає `HTTP 501 STREAMING_NOT_IMPLEMENTED`). |
| `GET` | `/v1/models` | Повертає віртуальну модель `privacy-router-auto` та налаштовані `vLLM` і хмарну моделі. |
| `GET` | `/health` | Живий стан `SQLite` (включно з `journal_mode`), `vLLM`, Cloud API та статус NER. |

### Трасувальні HTTP-заголовки відповіді

Кожна відповідь `/v1/chat/completions` містить:
- `X-Request-Id` — UUID запиту
- `X-Privacy-Route` — `CLOUD_DIRECT` | `LOCAL_ONLY` (у Фазі 2 додасться `SPLIT_EXECUTION`)
- `X-Risk-Level` — `PUBLIC` | `INTERNAL` | `RESTRICTED`
- `X-Entities-Detected` — кількість виявлених сутностей
- `X-Session-Tainted` — `true` | `false`
- `X-Fallback-Used` — `true` | `false`
- `X-Classification-Ms` — час роботи класифікатора в мс

### Приклад запиту

```bash
curl -X POST http://127.0.0.1:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "privacy-router-auto",
    "stream": false,
    "messages": [
      {"role": "user", "content": "Поясни принцип роботи SQLite WAL."}
    ],
    "privacy_options": {
      "force_local": false,
      "return_inspection": true
    }
  }'
```

### Приклад відповіді Fail-Closed (`HTTP 503`)

Якщо запит класифіковано як чутливий (наприклад, містить API-ключ або ввімкнено `force_local`), а локальний `vLLM` недоступний:

```json
{
  "error": {
    "code": "PRIVACY_BLOCK_LOCAL_UNAVAILABLE",
    "message": "Request classified as RESTRICTED cannot be routed to cloud providers and local vLLM is unavailable.",
    "request_id": "550e8400-e29b-41d4-a716-446655440000"
  }
}
```

---

## Конфігурація (`.env`)

| Змінна | За замовчуванням | Опис |
|---|---|---|
| `APP_HOST` / `APP_PORT` | `127.0.0.1` / `8000` | Адреса та порт FastAPI |
| `LOG_LEVEL` | `INFO` | Рівень структурованих JSON-логів |
| `MAX_REQUEST_BODY_BYTES` | `524288` | Максимальний розмір тіла запиту (байт) |
| `SQLITE_DB_PATH` | `./data/privacy_router.db` | Шлях до файлу БД SQLite (WAL) |
| `VAULT_TTL_MINUTES` | `30` | Час життя записів Vault у хвилинах |
| `VAULT_ENCRYPTION_KEY` | *(обов'язково)* | Валідний ключ шифрування `Fernet` |
| `VAULT_HMAC_KEY` | *(обов'язково)* | Секрет для HMAC-індексу (≥ 32 символи) |
| `VLLM_BASE_URL` | `http://localhost:8001/v1` | OpenAI-сумісний URL локального `vLLM` |
| `VLLM_MODEL` | `Qwen/Qwen2.5-3B-Instruct-AWQ` | Назва локальної моделі `vLLM` |
| `VLLM_API_KEY` | `local-token` | Токен авторизації для `vLLM` |
| `CLOUD_PROVIDER` | `openai` | Хмарний провайдер |
| `CLOUD_BASE_URL` | `https://api.openai.com/v1` | Базовий URL хмарного OpenAI-сумісного API |
| `CLOUD_API_KEY` | `sk-replace-me` | Ключ хмарного API |
| `CLOUD_MODEL` | `gpt-4o-mini` | Хмарна модель за замовчуванням |
| `CLOUD_INPUT_COST_PER_1M` / `CLOUD_OUTPUT_COST_PER_1M` | `0.15` / `0.60` | Тарифи ($ за 1M токенів) для оцінки витрат і економії |
| `ALLOW_CLOUD_TO_LOCAL_FALLBACK` | `true` | Fallback на `vLLM` для `PUBLIC`-запитів при недоступності хмари |
| `DEFAULT_HISTORY_POLICY` | `STICKY_LOCAL` | Політика історії сесії (`STICKY_LOCAL` \| `SANITIZE_HISTORY`) |
| `ROUTER_API_URL` | `http://127.0.0.1:8000` | Адреса FastAPI для процесу `Streamlit` |

---

## Структура проєкту

```text
.
├── app/
│   ├── main.py                     # FastAPI entrypoint, lifespan, MaxBodySizeMiddleware
│   ├── api/
│   │   ├── routes_openai.py        # /v1/chat/completions, /v1/models
│   │   ├── routes_audit.py         # /health
│   │   └── schemas.py              # Pydantic v2 схеми запитів/відповідей
│   ├── classifier/
│   │   ├── base.py                 # DetectedEntity, Layer1Pipeline
│   │   ├── regex_detector.py       # Патерни + Luhn/IBAN/РНОКПП/ЄДРПОУ + ReDoS timeout
│   │   └── entropy_detector.py     # Shannon Entropy + code-aware фільтри
│   ├── core/
│   │   ├── config.py               # Pydantic Settings та fail-fast валідація ключів
│   │   ├── crypto.py               # Fernet + HMAC-SHA256 сліпий індекс
│   │   └── logging.py              # Sanitized JSON-логування
│   ├── db/
│   │   ├── database.py             # aiosqlite, WAL pragmas, seed системних політик
│   │   ├── repository.py           # Типізовані запити до сесій, логів та політик
│   │   └── schema.sql              # SQLite DDL
│   ├── providers/
│   │   ├── base.py                 # BaseLLMProvider
│   │   ├── vllm_client.py          # Локальний адаптер vLLM
│   │   └── cloud_client.py         # Хмарний адаптер OpenAI
│   └── router/
│       ├── policy_engine.py        # Оцінка RiskLevel і RouteDecision
│       └── orchestrator.py         # Виконання маршрутів, Fail-Closed, fallback, аудит
├── ui/
│   ├── api_client.py               # HTTP-клієнт до FastAPI
│   └── streamlit_app.py            # Вебінтерфейс чату та статусу сервісів
├── tests/
│   ├── conftest.py
│   ├── unit/                       # Тести ядра, БД, детекторів і PolicyEngine
│   └── integration/                # Тести /v1/chat/completions та Fail-Closed із respx
├── docs/
│   └── TECH_SPEC.md                # Технічне завдання проєкту
├── .env.example
├── GEMINI.md
└── pyproject.toml
```

---

## Розробка та тестування

Перевірка лінтером `ruff` та запуск усіх тестів:

```bash
uv run ruff check .
uv run pytest
```
