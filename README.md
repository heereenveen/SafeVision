# Hybrid Privacy Router

Локальний OpenAI-сумісний шлюз маршрутизації LLM-запитів, який аналізує вхідні повідомлення на наявність технічних секретів і персональних даних (PII) до відправлення у хмарні API та забезпечує сувору політику **Fail-Closed**.

> Повна архітектура, схема БД, API-контракти й поетапний план описані у [docs/TECH_SPEC.md](docs/TECH_SPEC.md).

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
