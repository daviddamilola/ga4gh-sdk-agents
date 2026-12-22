"""Token storage port. The default keeps tokens in memory only; nothing is persisted."""

from __future__ import annotations

from typing import Protocol

from .models import TokenSet


class TokenStore(Protocol):
    """Implement this to keep tokens in a secure store (OS keychain, encrypted session, ...)."""

    def load(self, key: str) -> TokenSet | None: ...

    def save(self, key: str, tokens: TokenSet) -> None: ...

    def delete(self, key: str) -> None: ...


class AsyncTokenStore(Protocol):
    """The same port for stores that do I/O on the event loop (a database, a cache)."""

    async def load(self, key: str) -> TokenSet | None: ...

    async def save(self, key: str, tokens: TokenSet) -> None: ...

    async def delete(self, key: str) -> None: ...


class InMemoryTokenStore:
    def __init__(self) -> None:
        self._tokens: dict[str, TokenSet] = {}

    def load(self, key: str) -> TokenSet | None:
        return self._tokens.get(key)

    def save(self, key: str, tokens: TokenSet) -> None:
        self._tokens[key] = tokens

    def delete(self, key: str) -> None:
        self._tokens.pop(key, None)
