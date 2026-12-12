"""Minimal Phase 1 Streamlit chat interface talking solely via RouterAPIClient."""

import os
import uuid

import streamlit as st

from ui.api_client import ChatAPIResult, RouterAPIClient

DEFAULT_API_URL = os.getenv("ROUTER_API_URL", "http://127.0.0.1:8000")


def _init_state() -> None:
    if "session_id" not in st.session_state:
        st.session_state.session_id = str(uuid.uuid4())
    if "messages" not in st.session_state:
        st.session_state.messages = []
    if "api_url" not in st.session_state:
        st.session_state.api_url = DEFAULT_API_URL


def _render_route_badge(meta: dict) -> None:
    if not meta:
        return
    route = meta.get("route_taken", "UNKNOWN")
    risk = meta.get("risk_level", "UNKNOWN")
    clf_ms = meta.get("classification_ms", 0)
    inf_ms = meta.get("inference_ms", 0)
    detections = meta.get("detections") or []
    entity_types = ", ".join(sorted({d.get("entity_type", "?") for d in detections})) or "none"
    st.caption(
        f"Маршрут: `{route}` | Ризик: `{risk}` | "
        f"Виявлено: `{len(detections)}` ({entity_types}) | "
        f"Класифікація: `{clf_ms} ms` | Інференс: `{inf_ms} ms`"
    )


def main() -> None:
    """Render the minimal Phase 1 chat UI."""
    st.set_page_config(page_title="Hybrid Privacy Router — Phase 1", layout="wide")
    _init_state()

    with st.sidebar:
        st.title("Hybrid Privacy Router")
        st.caption("Фаза 1: Core Gateway & Layer 1")

        api_url = st.text_input("FastAPI URL", value=st.session_state.api_url)
        st.session_state.api_url = api_url
        client = RouterAPIClient(base_url=api_url)

        force_local = st.toggle("Paranoid Mode (force_local)", value=False)

        col1, col2 = st.columns(2)
        with col1:
            if st.button("Нова сесія", use_container_width=True):
                st.session_state.session_id = str(uuid.uuid4())
                st.session_state.messages = []
                st.rerun()
        with col2:
            refresh_health = st.button("Оновити статус", use_container_width=True)

        st.caption(f"Session ID: `{st.session_state.session_id}`")

        health = client.get_health()
        if refresh_health:
            health = client.get_health()

        st.subheader("Стан сервісів")
        if health.get("status") == "unreachable":
            st.error(f"FastAPI недоступний ({health.get('detail')})")
        else:
            sqlite_ok = health.get("sqlite", {}).get("available", False)
            journal = health.get("sqlite", {}).get("journal_mode", "?")
            vllm_ok = health.get("vllm", {}).get("available", False)
            vllm_model = health.get("vllm", {}).get("model", "-")
            cloud_ok = health.get("cloud", {}).get("available", False)
            cloud_model = health.get("cloud", {}).get("model", "-")

            st.write(f"SQLite (`{journal}`): {'OK' if sqlite_ok else 'DOWN'}")
            st.write(f"vLLM (`{vllm_model}`): {'OK' if vllm_ok else 'DOWN'}")
            st.write(f"Cloud (`{cloud_model}`): {'OK' if cloud_ok else 'DOWN'}")

    st.header("Чат із маршрутизацією приватності")

    for item in st.session_state.messages:
        with st.chat_message(item["role"]):
            st.markdown(item["content"])
            if item["role"] == "assistant" and item.get("privacy_metadata"):
                _render_route_badge(item["privacy_metadata"])

    prompt = st.chat_input("Введіть повідомлення...")
    if not prompt:
        return

    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    api_messages = [
        {"role": m["role"], "content": m["content"]}
        for m in st.session_state.messages
        if m["role"] in ("user", "assistant", "system")
    ]

    with st.chat_message("assistant"):
        with st.spinner("Аналіз та маршрутизація..."):
            result: ChatAPIResult = client.send_chat_completion(
                messages=api_messages,
                session_id=st.session_state.session_id,
                force_local=force_local,
                return_inspection=True,
            )

        if result.ok:
            st.markdown(result.content)
            _render_route_badge(result.privacy_metadata)
            if result.headers.get("X-Fallback-Used") == "true":
                st.info("Використано fallback на локальний vLLM через недоступність хмари.")
            st.session_state.messages.append(
                {
                    "role": "assistant",
                    "content": result.content,
                    "privacy_metadata": result.privacy_metadata,
                }
            )
        elif result.status_code == 503 and result.error_code == "PRIVACY_BLOCK_LOCAL_UNAVAILABLE":
            st.error(
                "Fail-Closed блокування (HTTP 503 PRIVACY_BLOCK_LOCAL_UNAVAILABLE): "
                "запит містить чутливі дані або потребує локального виконання, "
                "але локальний vLLM недоступний. Запит НЕ передано у хмару."
            )
        else:
            st.error(f"Помилка ({result.error_code}): {result.error_message}")


if __name__ == "__main__":
    main()
