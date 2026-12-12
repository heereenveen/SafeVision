"""HTTP client used exclusively by Streamlit UI to communicate with FastAPI."""

from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass(frozen=True, slots=True)
class ChatAPIResult:
    """Normalized response or error returned by POST /v1/chat/completions."""

    ok: bool
    status_code: int
    content: str = ""
    model: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    privacy_metadata: dict[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None


class RouterAPIClient:
    """Synchronous HTTP client for the Hybrid Privacy Router FastAPI backend."""

    def __init__(self, base_url: str = "http://127.0.0.1:8000", timeout: float = 125.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    def get_health(self) -> dict[str, Any]:
        """Fetch GET /health status from FastAPI."""
        try:
            response = httpx.get(f"{self._base_url}/health", timeout=3.0)
            response.raise_for_status()
            return dict(response.json())
        except Exception as exc:
            return {"status": "unreachable", "detail": type(exc).__name__}

    def send_chat_completion(
        self,
        messages: list[dict[str, str]],
        session_id: str,
        force_local: bool = False,
        return_inspection: bool = True,
    ) -> ChatAPIResult:
        """Send a non-streaming chat completion request via FastAPI."""
        payload = {
            "model": "privacy-router-auto",
            "stream": False,
            "messages": messages,
            "privacy_options": {
                "session_id": session_id,
                "force_local": force_local,
                "return_inspection": return_inspection,
            },
        }
        try:
            response = httpx.post(
                f"{self._base_url}/v1/chat/completions",
                json=payload,
                timeout=self._timeout,
            )
        except httpx.HTTPError as exc:
            return ChatAPIResult(
                ok=False,
                status_code=0,
                error_code="BACKEND_UNREACHABLE",
                error_message=f"Could not connect to router API: {type(exc).__name__}",
            )

        headers = {k: v for k, v in response.headers.items() if k.lower().startswith("x-")}
        data = response.json()

        if response.status_code == 200:
            choices = data.get("choices") or []
            assistant_text = ""
            if choices:
                assistant_text = str(choices[0].get("message", {}).get("content", ""))
            return ChatAPIResult(
                ok=True,
                status_code=200,
                content=assistant_text,
                model=str(data.get("model", "")),
                headers=headers,
                privacy_metadata=data.get("privacy_metadata") or {},
            )

        err = data.get("error") or {}
        return ChatAPIResult(
            ok=False,
            status_code=response.status_code,
            headers=headers,
            error_code=str(err.get("code") or f"HTTP_{response.status_code}"),
            error_message=str(err.get("message") or "Request failed"),
        )
