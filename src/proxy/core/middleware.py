"""ASGI request limits, bounded per-process rate limiting, and request-ID validation."""

from collections import OrderedDict, deque
import json
import math
import time
import uuid
from typing import Any

from proxy.config import get_settings


class RequestSecurityMiddleware:
    """Bound inbound bodies and proxy execution rates before request parsing."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self._requests: OrderedDict[str, deque[float]] = OrderedDict()
        self._max_tracked_clients = 10_000

    @staticmethod
    async def _respond(
        send: Any, status_code: int, detail: str, request_id: str,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-request-id", request_id.encode("ascii")),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    def _rate_limited(self, client_key: str, now: float, limit: int, window: float) -> tuple[bool, int]:
        requests = self._requests.get(client_key)
        if requests is None:
            if len(self._requests) >= self._max_tracked_clients:
                self._requests.popitem(last=False)
            requests = deque()
            self._requests[client_key] = requests
        else:
            self._requests.move_to_end(client_key)

        cutoff = now - window
        while requests and requests[0] <= cutoff:
            requests.popleft()
        if len(requests) >= limit:
            retry_after = max(1, math.ceil(window - (now - requests[0])))
            return True, retry_after
        requests.append(now)
        return False, 0

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = str(uuid.uuid4())
        headers = list(scope.get("headers", []))
        for name, value in headers:
            if name.lower() == b"x-request-id":
                try:
                    request_id = str(uuid.UUID(value.decode("ascii")))
                except (ValueError, UnicodeDecodeError, AttributeError):
                    pass
                break
        headers = [(name, value) for name, value in headers if name.lower() != b"x-request-id"]
        headers.append((b"x-request-id", request_id.encode("ascii")))
        scope["headers"] = headers
        scope.setdefault("state", {})["request_id"] = request_id

        settings = get_settings()
        body_parts: list[bytes] = []
        body_size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            body_size += len(chunk)
            if body_size > settings.max_request_body_bytes:
                await self._respond(send, 413, "Request body exceeds the configured size limit.", request_id)
                return
            body_parts.append(chunk)
            if not message.get("more_body", False):
                break

        if scope.get("method") == "POST" and scope.get("path") == "/v1/proxy/execute":
            client = scope.get("client")
            client_key = str(client[0]) if client else "unknown"
            limited, retry_after = self._rate_limited(
                client_key, time.monotonic(),
                settings.rate_limit_requests, settings.rate_limit_window_seconds,
            )
            if limited:
                await self._respond(
                    send, 429, "Rate limit exceeded; retry later.", request_id,
                    [(b"retry-after", str(retry_after).encode("ascii"))],
                )
                return

        body = b"".join(body_parts)
        delivered = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)
