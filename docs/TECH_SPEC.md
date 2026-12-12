# Технічне завдання: Hybrid Privacy Router (v1.0)

## 1. Загальні положення, межі проєкту та модель загроз

### 1.1. Мета системи
Створити локальний шлюз маршрутизації LLM-запитів (**Hybrid Privacy Router**), який аналізує вхідні повідомлення на наявність персональних даних (PII), технічних секретів і конфіденційного контексту, після чого автоматично обирає шлях виконання:

1. **`CLOUD_DIRECT`** — пряма передача у зовнішній хмарний API для нечутливих запитів.
2. **`SPLIT_EXECUTION`** — детермінована й контекстна псевдонімізація чутливих сутностей локально, передача очищеного запиту у хмарну LLM та зворотне відновлення даних у відповіді.
3. **`LOCAL_ONLY`** — повне виконання запиту на локальному сервері `vLLM` без мережевих викликів до зовнішніх провайдерів.

### 1.2. Технологічний стек
* **Мова та бекенд:** Python 3.11+, FastAPI, Pydantic v2, `httpx`, `uvicorn`, управління залежностями через `uv`.
* **Локальний інференс:** `vLLM` (OpenAI-сумісний HTTP endpoint).
* **Хмарні провайдери:** OpenAI API (базово) + щонайменше один додатковий адаптер (Anthropic або Gemini).
* **Детекція чутливості:** бібліотека `regex` (з таймаутом), валідатори контрольних сум, Shannon Entropy, `GLiNER` (`urchade/gliner_multi-v2.1`) через `onnxruntime` на CPU.
* **Сховище даних:** `SQLite` у режимі WAL (`aiosqlite`), шифрування значень через `cryptography.fernet.Fernet` та сліпий індекс через `HMAC-SHA256`.
* **Вебінтерфейс:** `Streamlit` + `Plotly`.
* **Інфраструктура та якість:** Docker, Docker Compose, `pytest`, `respx`, `ruff`, GitHub Actions.

### 1.3. Межі v1.0 (In-Scope vs Non-Goals)
* **У межах v1.0:**
  * Текстові запити та фрагменти коду (українська та англійська мови).
  * OpenAI-сумісний API (`POST /v1/chat/completions`) із підтримкою non-streaming та SSE streaming.
  * Трирівнева детекція чутливості, конфігурований Policy Engine, зашифрований сесійний Vault у `SQLite`.
  * Вебінтерфейс на `Streamlit` із 4 вкладками для інтерактивного тестування, інспекції маршрутів, керування політиками та перегляду аудит-логів.
  * Відтворюваний Eval-бенчмарк (точність детекції та затримка).
* **Поза межами v1.0 (Non-Goals):**
  * Обробка зображень, сканованих PDF та аудіо (OCR/VLM).
  * Багатокористувацька RBAC-авторизація та корпоративний SSO (система проєктується як локальний single-tenant сервіс).
  * Захист від скомпрометованої хост-машини (root-доступ до пам'яті процесу або файлу `.env`).

### 1.4. Модель загроз
Система знижує ризик випадкового витоку ключів доступу, персональних даних і конфіденційних фрагментів у логи та вибірки зовнішніх провайдерів LLM, а також запобігає їхньому потраплянню у власні логи та таблиці аудиту. Автоматична детекція не охоплює довільний неструктурований контекст без маркерів, тому система додатково надає ручний режим примусового локального виконання (**Paranoid Mode**) та попередню перевірку (**Dry-Run Inspector**).

---

## 2. Архітектура системи та потік обробки запиту

### 2.1. Компонентна структура
Взаємодія між шарами побудована за принципом єдиної точки запису: `Streamlit` не звертається напряму до `SQLite`, моделей чи зовнішніх API, а працює виключно через REST API `FastAPI`.

1. **API Gateway (`FastAPI`)** — приймає OpenAI-запити та адміністративні запити UI, валідує схеми (`Pydantic v2`), генерує `request_id`, застосовує ліміт розміру тіла запиту.
2. **Detection Pipeline** — запускає детермінований шар (Regex + контрольні суми + ентропія), локальний багатомовний NER (CPU ONNX) та опційний семантичний класифікатор (`vLLM`), повертаючи уніфікований список `DetectedEntity[]`.
3. **Policy Engine** — оцінює `DetectedEntity[]`, стан поточної сесії (`is_tainted`), активні правила з `SQLite` і прапорці запиту (`force_local`), визначаючи `RiskLevel` і `RouteDecision`.
4. **Vault & Sanitizer** — генерує консистентні плейсхолдери формату `[[PII:TYPE_N]]`, шифрує оригінали (`Fernet`) у `vault_sessions` і виконує зворотну підстановку (звичайну або потокову).
5. **Execution Orchestrator** — викликає цільовий провайдер (`vLLM` або Cloud), додає системний контракт для `SPLIT_EXECUTION` та забезпечує політику Fail-Closed.
6. **Provider Adapters** — єдиний асинхронний інтерфейс (`httpx.AsyncClient`) для `vLLM` і хмарних LLM.
7. **Persistence Layer (`SQLite` WAL)** — зберігає сесії, аудит-логи, статистику виявлених типів PII, політики та зашифровані мапінги.
8. **Web UI (`Streamlit`)** — клієнтський інтерфейс із 4 вкладками та графіками `Plotly`.

### 2.2. Життєвий цикл запиту (Request Lifecycle)
1. Надходить `POST /v1/chat/completions` із масивом `messages`, опційним `session_id` та параметрами `privacy_options`.
2. **Стан сесії:** система читає або створює запис у таблиці `sessions`.
3. **Класифікація:** аналізується останнє повідомлення користувача, а також усі попередні повідомлення масиву `messages`, якщо запит надійшов без збереженої чистої історії.
4. **Вирішення конфліктів спанів (`SpanResolver`):** при перекритті спанів різних детекторів залишається сутність із вищим пріоритетом дії (`LOCAL_ONLY` > `SPLIT_EXECUTION` > `ALLOW`); при рівному пріоритеті — довший спан; далі — вищий `confidence`.
5. **Прийняття рішення Policy Engine:**
   * Якщо увімкнено `force_local` (Paranoid Mode) або виявлено щонайменше одну сутність із дією `LOCAL_ONLY` → маршрут **`LOCAL_ONLY`**, сесія позначається `is_tainted = 1`, `highest_risk_level = 'RESTRICTED'`.
   * Якщо сесія вже `is_tainted = 1`:
     * за політикою `STICKY_LOCAL` (за замовчуванням) — усі наступні ходи сесії йдуть виключно маршрутом **`LOCAL_ONLY`**;
     * за політикою `SANITIZE_HISTORY` — перед відправкою в хмару кожен попередній хід проходить примусову санітизацію, а повідомлення рівня `RESTRICTED` виключаються з контексту хмарного запиту.
   * Якщо виявлено сутності з дією `SPLIT_EXECUTION` і сесія не містить `RESTRICTED` → маршрут **`SPLIT_EXECUTION`**.
   * Якщо чутливих сутностей немає і сесія чиста → маршрут **`CLOUD_DIRECT`**.
6. **Виконання:**
   * `LOCAL_ONLY`: запит передається у `vLLM` без змін.
   * `CLOUD_DIRECT`: запит передається у налаштований хмарний провайдер.
   * `SPLIT_EXECUTION`: текст маскується через Vault → додається системна інструкція збереження токенів → запит іде в хмару → відповідь деанонімізується через Vault.
7. **Логування та відповідь:** у `SQLite` записуються метадані транзакції (без сирих секретів), клієнту повертається OpenAI-сумісна відповідь із трасувальними HTTP-заголовками.

### 2.3. Потокова деанонімізація (SSE Streaming Buffer)
У режимі `stream=true` на маршруті `SPLIT_EXECUTION` кожен чанк відповіді хмарної LLM проходить через `StreamingDeanonymizer`:

* **Формат плейсхолдера:** `[[PII:TYPE_N]]` (наприклад, `[[PII:PERSON_1]]`, `[[PII:EMAIL_2]]`).
* **Алгоритм сковзного вікна:**
  1. До нового чанку спереду доклеюється буфер очікування (`pending_buffer`).
  2. Усі завершені патерни `\[\[PII:[A-Z0-9_]+_\d+\]\]` (а також м'які варіанти з пробілами/іншим регістром із розділу 4.3) негайно замінюються на значення з Vault.
  3. Хвіст рядка перевіряється на частковий збіг із префіксом плейсхолдера (`[`, `[[`, `[[P`, `[[PII:...` без закриваючих `]]`).
  4. Безпечна частина до початку потенційного плейсхолдера одразу емітиться клієнту в SSE-подію; потенційний хвіст лишається у `pending_buffer`.
  5. **Запобіжник буфера:** якщо довжина `pending_buffer` перевищує 48 символів без закриття `]]`, буфер примусово скидається як звичайний текст.
  6. При завершенні потоку (`finish_reason != null`) залишок `pending_buffer` фінально обробляється та відправляється клієнту.

---

## 3. Детекція чутливості та Policy Engine

### 3.1. Трирівневий пайплайн детекції

#### Layer 1: Детермінований шар (`regex_detector.py`, `entropy_detector.py`)
* **Секрети та ключі (`RESTRICTED` → `LOCAL_ONLY`):**
  * API-ключі: OpenAI (`sk-...`), AWS Access Key (`AKIA[0-9A-Z]{16}`), GitHub (`ghp_...`, `github_pat_...`), Stripe (`sk_live_...`, `rk_live_...`), Slack (`xox[baprs]-...`), Bearer JWT (`eyJ...`).
  * Приватні ключі (`-----BEGIN [A-Z ]*PRIVATE KEY-----`).
  * Облікові дані у URI підключень (`postgres://user:pass@`, `mongodb+srv://`, `redis://:pass@`).
  * Фінансові та державні ідентифікатори з перевіркою контрольних сум: номери платіжних карток (алгоритм Луна), IBAN (включно з `UA` — 29 символів, перевірка mod-97), український РНОКПП / ІПН (10 цифр із контрольною сумою), ЄДРПОУ (8 цифр за наявності контекстних маркерів `єдрпоу`, `edrpou`, `код`).
* **Структуровані PII (`INTERNAL` → `SPLIT_EXECUTION`):** Email, IPv4/IPv6, телефонні номери (включно з українськими форматами `+380...` / `0XX...`).
* **Користувацькі правила:** кастомні регулярні вирази та списки ключових слів із таблиці `policies`. Усі regex-правила виконуються через пакет `regex` із параметром `timeout=0.05` (50 мс).
* **Shannon Entropy (`entropy_detector.py`):** активується лише для токенів довжиною 20+ символів із порогом `H >= 4.2` (base64-подібні) або `H >= 3.3` (hex) **за умови** наявності контекстного ключа поруч (`token`, `secret`, `key`, `auth`, `password`, `bearer`, `api_key`) та явного виключення стандартних UUIDv4, 40-символьних git SHA-хешів і типових URL-шляхів.

#### Layer 2: Локальний багатомовний NER (`ner_detector.py`)
* Модель: **GLiNER** (`urchade/gliner_multi-v2.1`), запущена на CPU через `onnxruntime` (без використання CUDA, щоб уникати конкуренції за VRAM із `vLLM`).
* Типи сутностей: `PERSON`, `ORGANIZATION`, `LOCATION`, `ADDRESS`, `MONEY_AMOUNT`, `DATE_OF_BIRTH`, `CONTRACT_ID`.
* Чанкінг: тексти довші за 384 токени розбиваються на вікна з перекриттям 48 токенів; локальні координати знайдених спанів перераховуються в глобальні символьні зміщення вихідного тексту з дедуплікацією перекриттів.

#### Layer 3: Семантичний класифікатор — опційно (`semantic_detector.py`)
* Вимикається/вмикається параметром `ENABLE_SEMANTIC_LAYER` (за замовчуванням `false`).
* Запускається лише для текстів довших за 150 символів, яким Layer 1–2 присвоїли `PUBLIC`.
* Надсилає запит у локальний `vLLM` (`temperature=0.0`, `max_tokens=64`, жорсткий таймаут 1.5 с) з вимогою повернути JSON `{"risk_level": "PUBLIC|INTERNAL|RESTRICTED", "reason": "..."}`.
* При перевищенні таймауту або невалідному JSON спрацьовує Fail-Closed (запит трактується як `RESTRICTED`).

### 3.2. Базові системні політики (Seed Data при ініціалізації БД)
Під час першого запуску таблиця `policies` заповнюється системними правилами (`is_system = 1`):
* `API_KEY`, `PRIVATE_KEY`, `DB_URI_CREDENTIALS`, `HIGH_ENTROPY_SECRET`, `CREDIT_CARD`, `IBAN`, `UA_RNOKPP`, `UA_EDRPOU` → `risk_level='RESTRICTED'`, `action='LOCAL_ONLY'`.
* `PERSON`, `ORGANIZATION`, `EMAIL`, `PHONE`, `IP_ADDRESS`, `ADDRESS`, `MONEY_AMOUNT`, `DATE_OF_BIRTH`, `CONTRACT_ID` → `risk_level='INTERNAL'`, `action='SPLIT_EXECUTION'`.
* `LOCATION` → `risk_level='PUBLIC'`, `action='ALLOW'` (користувач може перевести на `SPLIT_EXECUTION` у UI).

### 3.3. Матриця рішень, Fail-Closed та Fallback

| Ситуація | Поведінка системи |
|---|---|
| `PUBLIC`, хмара доступна | `CLOUD_DIRECT` |
| `PUBLIC`, хмара недоступна (5xx / timeout) | Якщо `ALLOW_CLOUD_TO_LOCAL_FALLBACK=true` → fallback на `vLLM` із заголовком `X-Fallback-Used: true`; інакше `HTTP 502` |
| `INTERNAL`, хмара доступна | `SPLIT_EXECUTION` (або `LOCAL_ONLY` згідно з активною політикою) |
| `INTERNAL`, хмара недоступна | Якщо `ALLOW_CLOUD_TO_LOCAL_FALLBACK=true` → виконання на `vLLM` без маскування із заголовком `X-Fallback-Used: true` |
| `RESTRICTED`, `vLLM` доступний | Строго `LOCAL_ONLY` |
| `RESTRICTED`, `vLLM` недоступний | **Fail-Closed:** хмарний виклик заборонено. Повертається `HTTP 503` із кодом `PRIVACY_BLOCK_LOCAL_UNAVAILABLE` |
| Помилка або таймаут класифікатора (Layer 1–2) | **Fail-Closed:** запит трактується як `RESTRICTED` → `LOCAL_ONLY` (або `HTTP 503`, якщо `vLLM` недоступний) |

**Формат відповіді при Fail-Closed (`HTTP 503`):**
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

## 4. Механізм Split-Execution та Vault

### 4.1. Консистентна псевдонімізація (`app/router/vault.py`)
* У межах однієї `session_id` однакова нормалізована сутність (`strip()`, case-folding для `EMAIL` та `ORGANIZATION`) отримує один і той самий плейсхолдер (`[[PII:ORGANIZATION_1]]`).
* Пошук існуючого мапінгу виконується за сліпим індексом `lookup_hmac = HMAC-SHA256(VAULT_HMAC_KEY, f"{session_id}:{entity_type}:{normalized_value}")` без розшифрування всієї таблиці та без зберігання відкритих значень у БД.
* Оригінальне значення зберігається в `encrypted_value` зашифрованим за допомогою `Fernet(VAULT_ENCRYPTION_KEY)`.

### 4.2. Системний контракт для хмарної LLM
На маршруті `SPLIT_EXECUTION` оркестратор додає до системного промпту інструкцію:

> «Текст користувача містить анонімізовані маркери формату `[[PII:TYPE_N]]`. Трактуй їх як справжні значення, не змінюй їхній синтаксис, регістр або номери, не вигадуй нові маркери цього формату та зберігай їх у відповіді там, де потрібне посилання на відповідну сутність.»

### 4.3. Стійке відновлення (De-anonymization)
1. **Точне відновлення:** заміна точних збігів `[[PII:TYPE_N]]` за записами `vault_sessions` поточної сесії.
2. **М'яке відновлення:** розпізнавання дрібних відхилень моделі — наприклад, зайвих пробілів усередині (`[[ PII:PERSON_1 ]]`) або іншого регістру (`[[pii:person_1]]`), якщо відповідний ідентифікатор існує в поточній сесії.
3. **Фіксація аномалій:** якщо хмарна модель повернула неіснуючий маркер (наприклад, `[[PII:PERSON_9]]`), він залишається в тексті без змін, а лічильник `unmapped_placeholders_count` передається в `privacy_metadata`.

### 4.4. Розширений режим (Опція після Фази 3)
Додаткова опція `deep_abstraction` для складних документів: локальний `vLLM` формує знеособлену постановку задачі → хмарна LLM генерує структуру рішення/алгоритм → локальний `vLLM` підставляє приватні факти користувача в отриманий шаблон.

---

## 5. Інтеграція моделей та ресурсний профіль (`vLLM` + Cloud)

### 5.1. Інтерфейс провайдерів (`app/providers/base.py`)
Усі провайдери реалізують абстрактний клас `BaseLLMProvider`:
* `async def generate(self, messages, model, temperature, max_tokens) -> LLMResponse`
* `async def stream(self, messages, model, temperature, max_tokens) -> AsyncIterator[StreamChunk]`
* `async def health_check(self) -> ProviderHealth`

Адаптери у v1.0:
* `VLLMProvider` — локальний OpenAI-сумісний HTTP-клієнт (`VLLM_BASE_URL`).
* `OpenAIProvider` — хмарний OpenAI-сумісний клієнт.
* `AnthropicProvider` або `GeminiProvider` — другий хмарний адаптер для перевірки незалежності оркестратора від конкретного API.

### 5.2. Ресурсний профіль (орієнтовні рекомендації)
* **6–8 ГБ VRAM:** 4-бітні квантизовані моделі 3B–4B (наприклад, `Qwen/Qwen2.5-3B-Instruct-AWQ`) із прапорцями `--gpu-memory-utilization 0.80 --max-model-len 4096 --enforce-eager`.
* **12–16 ГБ VRAM:** 4-бітні моделі 7B–8B (наприклад, `Qwen/Qwen2.5-7B-Instruct-AWQ`) із `--gpu-memory-utilization 0.85 --max-model-len 8192`.
* **CPU / RAM:** `GLiNER` ONNX (CPU) + `FastAPI` + `Streamlit` зазвичай споживають орієнтовно 1.2–2.5 ГБ RAM і не забирають VRAM у `vLLM`.

### 5.3. Таймаути та Retry-політика
* `vLLM`: connect timeout 3 с, read timeout 120 с, без автоматичного fallback у хмару.
* Cloud API: connect timeout 5 с, read timeout 60 с, до 2 повторних спроб з exponential backoff лише на `HTTP 429`, `502`, `503`, `504`.

---

## 6. Специфікація API (`FastAPI`)

### 6.1. Перелік ендпоінтів

| Метод | Шлях | Призначення |
|---|---|---|
| `POST` | `/v1/chat/completions` | Основний OpenAI-сумісний endpoint маршрутизації (підтримка `stream: bool`). |
| `GET` | `/v1/models` | Повертає віртуальну модель `privacy-router-auto` та налаштовані локальні/хмарні моделі. |
| `POST` | `/api/v1/inspect` | **Dry-Run:** запускає детектори й Policy Engine без виклику LLM; повертає рівень ризику, маршрут, знайдені сутності зі спанами та санітизований текст. |
| `GET` | `/api/v1/policies` | Список усіх правил маршрутизації. |
| `POST` | `/api/v1/policies` | Створення користувацького правила (з валідацією regex та захистом від ReDoS). |
| `PATCH` | `/api/v1/policies/{id}` | Оновлення `action`, `min_confidence`, `risk_level`, `is_active`. |
| `DELETE` | `/api/v1/policies/{id}` | Видалення користувацького правила (`is_system = 0`). |
| `POST` | `/api/v1/policies/test` | Тестування довільного regex-патерну на прикладі тексту до збереження. |
| `GET` | `/api/v1/logs` | Пагінований список аудит-логів із фільтрами (`from`, `to`, `risk_level`, `route`, `session_id`, `only_errors`). |
| `GET` | `/api/v1/logs/export` | Експорт відфільтрованих логів у `CSV` або `JSON` (`?format=csv|json`). |
| `GET` | `/api/v1/stats` | Агреговані метрики для дашборду (розподіл маршрутів, топ типів PII, p50/p95 latency, оціночні витрати й економія). |
| `DELETE` | `/api/v1/sessions/{session_id}/vault` | Негайне видалення всіх записів Vault для вказаної сесії. |
| `GET` | `/health` | Стан `FastAPI`, `SQLite`, NER-рушія, `vLLM` та хмарного провайдера. |

### 6.2. Контракт `POST /v1/chat/completions`

**Приклад запиту:**
```json
{
  "model": "privacy-router-auto",
  "stream": false,
  "messages": [
    {
      "role": "user",
      "content": "Напиши лист клієнту Іван Коваленко (ivan.k@company.ua) щодо контракту №451."
    }
  ],
  "privacy_options": {
    "session_id": "550e8400-e29b-41d4-a716-446655440000",
    "force_local": false,
    "history_policy": "STICKY_LOCAL",
    "enable_semantic_layer": false,
    "return_inspection": true
  }
}
```

**Обов'язкові HTTP-заголовки відповіді (для non-streaming і SSE streaming):**
* `X-Request-Id`: UUID запиту
* `X-Privacy-Route`: `CLOUD_DIRECT` | `SPLIT_EXECUTION` | `LOCAL_ONLY`
* `X-Risk-Level`: `PUBLIC` | `INTERNAL` | `RESTRICTED`
* `X-Entities-Detected`: ціле число
* `X-Session-Tainted`: `true` | `false`
* `X-Fallback-Used`: `true` | `false`
* `X-Classification-Ms`: час роботи класифікатора в мс

**Приклад відповіді (при `return_inspection: true`):**
```json
{
  "id": "chatcmpl-9f8a12bc",
  "object": "chat.completion",
  "model": "gpt-4o-mini",
  "choices": [
    {
      "index": 0,
      "message": {
        "role": "assistant",
        "content": "Шановний Іване Коваленко..."
      },
      "finish_reason": "stop"
    }
  ],
  "usage": {
    "prompt_tokens": 58,
    "completion_tokens": 112,
    "total_tokens": 170
  },
  "privacy_metadata": {
    "route_taken": "SPLIT_EXECUTION",
    "risk_level": "INTERNAL",
    "sanitized_prompt": "Напиши лист клієнту [[PII:PERSON_1]] ([[PII:EMAIL_1]]) щодо контракту №451.",
    "detections": [
      {"entity_type": "PERSON", "source": "NER", "confidence": 0.94, "action": "MASKED"},
      {"entity_type": "EMAIL", "source": "REGEX", "confidence": 1.0, "action": "MASKED"}
    ],
    "unmapped_placeholders_count": 0,
    "classification_ms": 64,
    "inference_ms": 940
  }
}
```

---

## 7. Схема бази даних (`SQLite`) та шифрування

Під час відкриття з'єднання виконуються прагми:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

### 7.1. SQL DDL (`app/db/schema.sql`)
```sql
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    is_tainted INTEGER NOT NULL DEFAULT 0,
    highest_risk_level TEXT NOT NULL DEFAULT 'PUBLIC'
        CHECK (highest_risk_level IN ('PUBLIC', 'INTERNAL', 'RESTRICTED')),
    history_policy TEXT NOT NULL DEFAULT 'STICKY_LOCAL'
        CHECK (history_policy IN ('STICKY_LOCAL', 'SANITIZE_HISTORY'))
);

CREATE TABLE IF NOT EXISTS requests_log (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('PUBLIC', 'INTERNAL', 'RESTRICTED')),
    route_taken TEXT NOT NULL CHECK (route_taken IN ('CLOUD_DIRECT', 'LOCAL_ONLY', 'SPLIT_EXECUTION')),
    provider_used TEXT NOT NULL,
    model_used TEXT NOT NULL,
    fallback_used INTEGER NOT NULL DEFAULT 0,
    sanitized_preview TEXT,
    classification_ms INTEGER NOT NULL,
    inference_ms INTEGER NOT NULL,
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    estimated_cost_usd REAL DEFAULT 0.0,
    estimated_saved_usd REAL DEFAULT 0.0,
    status_code INTEGER NOT NULL DEFAULT 200,
    error_code TEXT,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_requests_session ON requests_log(session_id);
CREATE INDEX IF NOT EXISTS idx_requests_route ON requests_log(route_taken);

CREATE TABLE IF NOT EXISTS pii_detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    detector_source TEXT NOT NULL CHECK (detector_source IN ('REGEX', 'ENTROPY', 'NER', 'SEMANTIC')),
    confidence REAL NOT NULL,
    action_taken TEXT NOT NULL CHECK (action_taken IN ('MASKED', 'ROUTED_LOCAL', 'ALLOWED')),
    FOREIGN KEY (request_id) REFERENCES requests_log(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_detections_request ON pii_detections(request_id);
CREATE INDEX IF NOT EXISTS idx_detections_type ON pii_detections(entity_type);

CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    entity_type TEXT NOT NULL,
    detector_type TEXT NOT NULL CHECK (detector_type IN ('BUILTIN', 'CUSTOM_REGEX', 'KEYWORD_LIST')),
    pattern TEXT,
    min_confidence REAL NOT NULL DEFAULT 0.70,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('PUBLIC', 'INTERNAL', 'RESTRICTED')),
    action TEXT NOT NULL CHECK (action IN ('ALLOW', 'SPLIT_EXECUTION', 'LOCAL_ONLY')),
    is_system INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    lookup_hmac TEXT NOT NULL,
    placeholder TEXT NOT NULL,
    encrypted_value BLOB NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(session_id, lookup_hmac),
    UNIQUE(session_id, placeholder),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_vault_expires ON vault_sessions(expires_at);
```

### 7.2. Шифрування та життєвий цикл Vault
* На старті `FastAPI` валідує `VAULT_ENCRYPTION_KEY` (валідний ключ `Fernet`) та `VAULT_HMAC_KEY` (щонайменше 32 символи). Якщо ключ відсутній або невалідний — сервіс завершує запуск із помилкою (fail-fast).
* У `lifespan` `FastAPI` запускається фонова `asyncio`-задача, яка кожні 5 хвилин виконує `DELETE FROM vault_sessions WHERE expires_at <= ?` (UTC ISO-8601).
* Кожен `SELECT` із `vault_sessions` додатково фільтрує `AND expires_at > ?`.

---

## 8. Специфікація інтерфейсу користувача (`Streamlit`)

Інтерфейс (`ui/streamlit_app.py`) працює як окремий процес і звертається до бекенду виключно через `ui/api_client.py`.

1. **Вкладка 1 — Chat & Live Inspector:**
   * Панель статусу: індикатори `vLLM` (і назва активної моделі) та Cloud API, перемикач **Paranoid Mode** (`force_local`), вибір політики історії (`STICKY_LOCAL` / `SANITIZE_HISTORY`), кнопки «Нова чиста сесія» та «Очистити Vault».
   * Кнопка **Dry-Run (Перевірити без відправки):** викликає `POST /api/v1/inspect` і підсвічує знайдені сутності кольорами за рівнем ризику до реального виклику LLM.
   * Чат-панель із підтримкою SSE-стрімінгу.
   * Бокова панель інспекції: бейдж маршруту, статус `is_tainted`, розбивка часу (`classification_ms` vs `inference_ms`), таблиця знайдених сутностей та блок **Diff («Оригінал» vs «Payload, відправлений у хмару»)** для `SPLIT_EXECUTION`.
2. **Вкладка 2 — Privacy & Cost Dashboard:**
   * Фільтр періоду (24 год / 7 днів / 30 днів / весь час).
   * KPI-картки: усього запитів, % локальних запитів, кількість попереджених `RESTRICTED`-витоків, оціночна витрата на хмару ($) та оціночна економія ($) за тарифом із `.env`.
   * Графіки `Plotly`: розподіл маршрутів по днях (stacked bar), рейтинг типів виявлених сутностей, розподіл затримок по маршрутах.
3. **Вкладка 3 — Policy Manager:**
   * Таблиця системних і користувацьких правил із перемиканням `is_active`, `action` та `min_confidence`.
   * Форма додавання кастомного regex або списку стоп-слів із **Live-тестером** (`POST /api/v1/policies/test`), який одразу показує збіги та час виконання патерну.
4. **Вкладка 4 — Audit Logs:**
   * Таблиця запитів із фільтрами за датою, рівнем ризику, маршрутом та наявністю помилок/fallback.
   * Кнопки експорту відфільтрованого набору у `CSV` та `JSON`.

---

## 9. Нефункціональні вимоги, безпека та конфігурація

### 9.1. Продуктивність (цільові орієнтири)
* Layer 1 (Regex + Entropy): типово 2–10 мс на текст до 1000 токенів.
* Layer 2 (GLiNER ONNX на CPU): орієнтовно 40–130 мс на текст до 500 токенів; для довших текстів масштабується приблизно лінійно від кількості чанків.
* Сумарний overhead маршрутизатора (без Layer 3 та інференсу LLM): цільовий орієнтир до 150 мс на p50 і до 300 мс на p95.

### 9.2. Вимоги безпеки
* **Sanitized Logging:** кастомний `logging.Filter` блокує потрапляння полів `prompt`, `content`, `messages` та `encrypted_value` у stdout, файли логів і traceback-и (дозволені лише `request_id`, довжина тексту, типи сутностей і таймінги).
* **Захист від ReDoS:** користувацькі regex обмежені довжиною 256 символів і виконуються через бібліотеку `regex` із `timeout=0.05`; при перевищенні таймауту правило пропускається з попередженням у лог без блокування event loop.
* **Мережева ізоляція:** за замовчуванням `FastAPI` і `Streamlit` прив'язані до `127.0.0.1`.
* **Ліміт тіла запиту:** 512 КБ за замовчуванням (`MAX_REQUEST_BODY_BYTES`).

### 9.3. Конфігурація (`.env.example`)
```ini
# Server
APP_HOST=127.0.0.1
APP_PORT=8000
LOG_LEVEL=INFO
MAX_REQUEST_BODY_BYTES=524288

# Database & Vault
SQLITE_DB_PATH=./data/privacy_router.db
VAULT_TTL_MINUTES=30
VAULT_ENCRYPTION_KEY=replace_with_fernet_key
VAULT_HMAC_KEY=replace_with_random_32_byte_hex

# Local vLLM
VLLM_BASE_URL=http://localhost:8001/v1
VLLM_MODEL=Qwen/Qwen2.5-3B-Instruct-AWQ
VLLM_API_KEY=local-token

# Cloud Provider
CLOUD_PROVIDER=openai
CLOUD_API_KEY=sk-replace-me
CLOUD_MODEL=gpt-4o-mini
CLOUD_INPUT_COST_PER_1M=0.15
CLOUD_OUTPUT_COST_PER_1M=0.60

# Routing & Classifier
NER_MODEL_PATH=urchade/gliner_multi-v2.1
NER_USE_ONNX=true
ENABLE_SEMANTIC_LAYER=false
ALLOW_CLOUD_TO_LOCAL_FALLBACK=true
DEFAULT_HISTORY_POLICY=STICKY_LOCAL
```

---

## 10. Тестування, бенчмаркінг і план реалізації

### 10.1. Стратегія тестування (`pytest`)
* **Unit-тести (`tests/unit/`):** валідатори контрольних сум (Luhn, UA IBAN, РНОКПП), ентропійний фільтр на фрагментах коду (UUID і git SHA не дають хибних спрацювань), `SpanResolver`, `StreamingDeanonymizer` (плейсхолдер, розрізаний на 2 чанки, 3 чанки та посимвольно), шифрування й TTL у Vault.
* **Integration-тести (`tests/integration/`):** сценарії всіх трьох маршрутів із mock HTTP-провайдерами (`respx`), Multi-turn Session Tainting (1-й хід із API-ключем → 2-й «чистий» хід не передається у хмару), Fail-Closed при недоступному `vLLM` (`HTTP 503`, 0 викликів хмарного mock).
* **Security-тести (`tests/security/`):** перевірка `caplog`, `requests_log` і `pii_detections` на відсутність сирих секретів; тест ReDoS-патерну `(a+)+$` у Policy Manager.

### 10.2. Eval-бенчмарк (`eval/`)
Синтетичний розмічений датасет `eval/dataset.jsonl` (~200 прикладів у 5 категоріях, українська + англійська + код):
1. Чисті технічні та побутові запити (`PUBLIC`).
2. Ділові тексти з ПІБ, email, телефонами, організаціями (`INTERNAL` → `SPLIT_EXECUTION`).
3. Логи, `.env`, фрагменти коду з ключами/токенами/IBAN/РНОКПП (`RESTRICTED` → `LOCAL_ONLY`).
4. Код із довгими хешами, UUID, URL-шляхами без секретів (стрес-тест на False Positives).
5. Багатоходові діалоги з появою секрету на різних ходах.

**Цільові орієнтири для звіту в `README.md`:**
* Recall на критичних секретах (`RESTRICTED`): орієнтир від 0.95+.
* F1 на багатомовному PII (`INTERNAL`): орієнтир від 0.85+.
* False Positive Rate на звичайному коді: бажано нижче 5–8%.
* Коректність відновлення плейсхолдерів у `SPLIT_EXECUTION`: орієнтир від 0.95+.
* Заміряна затримка маршрутизації p50 / p95 у мілісекундах.

### 10.3. Поетапний план реалізації та Definition of Done (DoD)

| Етап | Обсяг робіт | Definition of Done |
|---|---|---|
| **Фаза 1: Core Gateway & Layer 1** | Каркас `pyproject.toml` (`uv`), `app/core/*`, `SQLite` DDL (WAL) + seed системних політик, `VLLMProvider` + `OpenAIProvider`, Layer 1 (Regex + контрольні суми + Entropy), базовий `PolicyEngine` (`PUBLIC`/`RESTRICTED`), Fail-Closed, `/v1/chat/completions` (non-streaming), мінімальний чат у `Streamlit`. | Запит із секретом іде на `vLLM`, чистий — у хмару; при недоступному `vLLM` чутливий запит повертає `503` (0 викликів у хмару); `ruff` та unit/integration тести Фази 1 зелені. |
| **Фаза 2: Multilingual NER, Vault & Streaming Split-Execution** | `GLiNER` (ONNX CPU) із чанкінгом, `SpanResolver`, зашифрований `vault_sessions` із HMAC-індексом і фоновим TTL-очищенням, `SPLIT_EXECUTION` (non-streaming + SSE `StreamingDeanonymizer`), Session Tainting (`STICKY_LOCAL` / `SANITIZE_HISTORY`), `POST /api/v1/inspect`, вкладка Chat & Live Inspector із Diff-блоком. | Українські й англійські ПІБ/організації консистентно замінюються на `[[PII:...]]` у стрімінгу без розривів; у хмару йде лише санітизований payload; забруднена сесія не протікає на наступних ходах. |
| **Фаза 3: Policy Manager, Dashboard & Semantic Layer** | CRUD `/api/v1/policies*` (з `/test` та ReDoS-захистом), `/api/v1/logs*` (пагінація + експорт CSV/JSON), `/api/v1/stats`, опційний Layer 3 через `vLLM`, вкладки Policy Manager, Dashboard (`Plotly`) та Audit Logs у `Streamlit`. | Нове правило з UI спрацьовує на наступному запиті без рестарту; дашборд і експорт логів працюють без помилок у браузері; у логах немає сирих секретів. |
| **Фаза 4: Eval, Hardening & Packaging** | `eval/dataset.jsonl` + `eval/run_eval.py`, `tests/security/`, `Dockerfile`, `docker-compose.yml` (профілі з GPU для `vLLM` і без нього), GitHub Actions (`ruff` + `pytest`), `README.md` із таблицею бенчмарків. | Проєкт запускається через `docker compose up`, CI зелений, `README.md` містить відтворювані результати `eval/run_eval.py`. |

### 10.4. Структура репозиторію
```text
hybrid-privacy-router/
├── docs/
│   └── TECH_SPEC.md
├── app/
│   ├── main.py                     # FastAPI app, lifespan (DB init, seed, TTL task)
│   ├── core/
│   │   ├── config.py               # Pydantic Settings (.env валідація)
│   │   ├── crypto.py               # Fernet + HMAC blind index
│   │   └── logging.py              # Sanitized JSON logging filter
│   ├── api/
│   │   ├── routes_openai.py        # /v1/chat/completions, /v1/models
│   │   ├── routes_inspect.py       # /api/v1/inspect
│   │   ├── routes_policies.py      # /api/v1/policies*
│   │   └── routes_audit.py         # /api/v1/logs*, /api/v1/stats, /health
│   ├── classifier/
│   │   ├── base.py                 # DetectedEntity, SpanResolver
│   │   ├── regex_detector.py       # Патерни + Luhn/IBAN/РНОКПП + ReDoS timeout
│   │   ├── entropy_detector.py     # Shannon entropy + code-aware фільтри
│   │   ├── ner_detector.py         # GLiNER ONNX (CPU) + chunking
│   │   └── semantic_detector.py    # Опційний Layer 3 через vLLM
│   ├── router/
│   │   ├── policy_engine.py        # RiskLevel, RouteDecision, Session Tainting
│   │   ├── vault.py                # Псевдонімізація, SQLite Vault, TTL purge
│   │   ├── streaming.py            # StreamingDeanonymizer (sliding window)
│   │   └── orchestrator.py         # Виконання маршрутів, Fail-Closed, fallback
│   ├── providers/
│   │   ├── base.py                 # BaseLLMProvider
│   │   ├── vllm_client.py
│   │   └── cloud_client.py         # OpenAI / Anthropic / Gemini
│   └── db/
│       ├── database.py             # aiosqlite пул, PRAGMA WAL
│       ├── schema.sql
│       └── repository.py           # Типізовані запити до таблиць
├── ui/
│   ├── api_client.py               # HTTP-клієнт до FastAPI
│   └── streamlit_app.py            # 4 вкладки (Chat/Inspector, Dashboard, Policies, Logs)
├── eval/
│   ├── dataset.jsonl
│   └── run_eval.py
├── tests/
│   ├── unit/
│   ├── integration/
│   └── security/
├── .github/
│   └── workflows/
│       └── ci.yml
├── docker-compose.yml
├── Dockerfile
├── pyproject.toml
├── .env.example
├── GEMINI.md
└── README.md
```