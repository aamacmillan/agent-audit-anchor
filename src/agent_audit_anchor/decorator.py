"""Record a function call without storing its raw arguments or result."""

from __future__ import annotations

import functools
import inspect
import time
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar, cast

from agent_audit_anchor.canonical import canonical_dumps, digest_bytes, digest_text
from agent_audit_anchor.log import AuditLog

F = TypeVar("F", bound=Callable[..., Any])


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, bool | str | int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("non-finite float")
        return value
    if isinstance(value, bytes):
        return {"__bytes_sha256__": digest_bytes(value)}
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return {
        "__type__": type(value).__name__,
        "__repr_sha256__": digest_text(repr(value)),
    }


def _call_text(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    payload = {
        "args": [_jsonable(item) for item in args],
        "kwargs": {str(key): _jsonable(item) for key, item in kwargs.items()},
    }
    return canonical_dumps(payload)


def _result_output(result: Any) -> bytes | str:
    if isinstance(result, bytes):
        return result
    if isinstance(result, str):
        return result
    return canonical_dumps(_jsonable(result))


def audited(log: AuditLog, actor: str, action: str | None = None) -> Callable[[F], F]:
    """Decorator that appends one record for each call.

    The record action defaults to the function name. The input digest covers
    a canonical JSON object ``{"args": [...], "kwargs": {...}}``. Bytes in
    the arguments are replaced by their SHA-256 before that object is hashed.
    Other non-JSON values are replaced by their type name and a digest of
    ``repr``. The raw arguments are not stored.

    The output digest is the SHA-256 of a ``bytes`` result, the UTF-8 of a
    ``str`` result, or the canonical JSON of any other result. ``None`` is
    encoded as JSON null. On an exception the output is the digest of empty
    bytes, and the metadata carries ``exception_type`` plus a digest of the
    exception text. The exception is then re-raised. Metadata also carries
    ``status`` (``ok`` or ``error``) and ``duration_ms``.

    An ``async def`` function is wrapped with another coroutine. The record
    is written after the awaited call returns, or after it raises.
    """

    if not isinstance(actor, str) or actor == "":
        raise ValueError("actor must be a non-empty string")

    def decorate(fn: F) -> F:
        name = action or fn.__name__

        def record_error(
            args: tuple[Any, ...],
            kwargs: dict[str, Any],
            started: float,
            exc: BaseException,
        ) -> None:
            log.append(
                actor=actor,
                action=name,
                input=_call_text(args, kwargs),
                output=b"",
                metadata={
                    "status": "error",
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                    "exception_type": type(exc).__name__,
                    "exception_digest": digest_text(str(exc)),
                },
            )

        def record_ok(
            args: tuple[Any, ...],
            kwargs: dict[str, Any],
            started: float,
            result: Any,
        ) -> None:
            log.append(
                actor=actor,
                action=name,
                input=_call_text(args, kwargs),
                output=_result_output(result),
                metadata={
                    "status": "ok",
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                },
            )

        if inspect.iscoroutinefunction(fn):
            async_fn = cast(Callable[..., Awaitable[Any]], fn)

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                started = time.perf_counter()
                try:
                    result = await async_fn(*args, **kwargs)
                except Exception as exc:
                    record_error(args, kwargs, started, exc)
                    raise
                record_ok(args, kwargs, started, result)
                return result

            return cast(F, async_wrapper)

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            started = time.perf_counter()
            try:
                result = fn(*args, **kwargs)
            except Exception as exc:
                record_error(args, kwargs, started, exc)
                raise
            record_ok(args, kwargs, started, result)
            return result

        return cast(F, wrapper)

    return decorate
