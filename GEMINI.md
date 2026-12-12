# Hybrid Privacy Router — Project Rules

## Source of Truth
- Always follow architecture, SQL schema, API contracts, and phase boundaries in `docs/TECH_SPEC.md`.
- Do not implement features from later phases unless explicitly asked.

## Environment & Tooling
- Use `uv` for dependency management (`uv add`, `uv run pytest`, `uv run ruff check .`).
- Target Python 3.11+, FastAPI, Pydantic v2, aiosqlite (SQLite WAL), Streamlit, Plotly.
- Keep code concise and clean; avoid redundant inline comments unless documenting non-obvious security invariants.

## Security & Architecture Invariants (Strict)
1. **Fail-Closed:** On classifier failure, timeout, or unavailable `vLLM` for `RESTRICTED` requests, NEVER fall back to a cloud provider. Return HTTP 503 `PRIVACY_BLOCK_LOCAL_UNAVAILABLE`.
2. **Zero Secret Leakage:** Never log raw prompts, `messages`, `content`, or decrypted Vault values in logs, tracebacks, or `requests_log`.
3. **ReDoS Protection:** Always use the `regex` package with `timeout=0.05` (not stdlib `re`) for user-defined policy patterns.
4. **VRAM Isolation:** Local NER (`GLiNER` ONNX) MUST run on CPU (`onnxruntime`), never on CUDA, to avoid VRAM contention with `vLLM`.
5. **Single Write Boundary:** `Streamlit` UI must talk only to `FastAPI` via HTTP (`ui/api_client.py`), never directly to `SQLite` or LLM providers.

## Verification Loop
- After every code change, run `uv run ruff check .` and `uv run pytest`.
- When a test fails, fix the implementation, not the test — never weaken assertions or add `pytest.mark.skip` to pass checks.