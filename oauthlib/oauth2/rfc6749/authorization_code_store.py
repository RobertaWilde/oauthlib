"""
oauthlib.oauth2.rfc6749.authorization_code_store
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Authorization code lifecycle tracking.

OAuth 2.0 authorization codes are single-use credentials.  The grant type
cannot enforce that property by calling ``validate_code`` and then, some time
later, ``invalidate_authorization_code``: two concurrent token requests can
both pass the check before either request invalidates the code.

This module models the lifecycle as three states and only advances it with an
atomic compare-and-swap operation::

    pending --consume--> consumed
       |                   |
       +------revoke-------+-----> revoked

``pending`` is the initial state, ``consumed`` means a token request has
claimed the code, and ``revoked`` is terminal.  A failed redemption can move a
code from ``consumed`` back to ``pending``; this is the compensation path for
crashes or errors during token issuance.

``InMemoryAuthorizationCodeStore`` is intended for single-process deployments
and for tests.  Multi-process deployments should provide an implementation of
the same small interface backed by a database, using a conditional update
(``UPDATE ... WHERE state = expected``) to implement ``compare_and_swap``.
"""
from __future__ import annotations

import threading
import time
from enum import Enum
from typing import NamedTuple, Optional


class AuthorizationCodeState(str, Enum):
    """Lifecycle state of an authorization code."""

    PENDING = 'pending'
    CONSUMED = 'consumed'
    REVOKED = 'revoked'


PENDING = AuthorizationCodeState.PENDING
CONSUMED = AuthorizationCodeState.CONSUMED
REVOKED = AuthorizationCodeState.REVOKED

_ALLOWED_TRANSITIONS = frozenset({
    (PENDING, CONSUMED),
    (PENDING, REVOKED),
    (CONSUMED, PENDING),
    (CONSUMED, REVOKED),
})


class AuthorizationCodeRecord(NamedTuple):
    code: str
    client_id: Optional[str]
    state: AuthorizationCodeState
    expires_at: Optional[float]
    created_at: float
    updated_at: float
    metadata: object


class _MutableRecord:
    __slots__ = ('client_id', 'created_at', 'expires_at', 'metadata', 'state', 'updated_at')

    def __init__(self, client_id, state, expires_at, now, metadata):
        self.client_id = client_id
        self.state = state
        self.expires_at = expires_at
        self.created_at = now
        self.updated_at = now
        self.metadata = metadata

    def snapshot(self, code):
        return AuthorizationCodeRecord(
            code=code,
            client_id=self.client_id,
            state=self.state,
            expires_at=self.expires_at,
            created_at=self.created_at,
            updated_at=self.updated_at,
            metadata=self.metadata,
        )


class InMemoryAuthorizationCodeStore:
    """Thread-safe in-memory authorization code store.

    All state changes happen while holding a single lock.  The critical
    section is a dictionary lookup and a state comparison, so the mutual
    exclusion cost is constant (and small) per operation.

    The store accepts an optional ``clock`` callable for tests.  ``expires_at``
    values are absolute timestamps in the clock's units; ``None`` means the
    code has no expiry.
    """

    def __init__(self, clock=None):
        self._clock = clock or time.time
        self._records = {}
        self._unregistered_inflight = set()
        self._unregistered_contended = set()
        self._lock = threading.Lock()

    def now(self):
        """Return the current time in the store's clock units."""
        return self._clock()

    def register(self, code, client_id=None, expires_at=None, metadata=None):
        """Create or replace a code in the ``pending`` state.

        Registering is used after ``save_authorization_code`` succeeds.  Code
        collisions are extraordinarily unlikely.  An already consumed or
        revoked record is never resurrected; in that (buggy) collision case
        the existing terminal record wins.
        """
        now = self._clock()
        record = _MutableRecord(
            client_id=client_id,
            state=PENDING,
            expires_at=expires_at,
            now=now,
            metadata=metadata,
        )
        with self._lock:
            self._unregistered_inflight.discard(code)
            self._unregistered_contended.discard(code)
            existing = self._records.get(code)
            if existing is not None and existing.state in (CONSUMED, REVOKED):
                return existing.snapshot(code)
            self._records[code] = record
        return record.snapshot(code)

    def get(self, code, client_id=None):
        """Return an immutable snapshot of a stored record, or ``None``."""
        with self._lock:
            record = self._records.get(code)
            if record is None:
                return None
            if client_id is not None and record.client_id is not None \
                    and record.client_id != client_id:
                return None
            return record.snapshot(code)

    def get_state(self, code, client_id=None):
        """Return the stored state, or ``None`` for an unknown code."""
        record = self.get(code, client_id=client_id)
        return record.state if record is not None else None

    def compare_and_swap(self, code, expected, new, client_id=None, now=None):
        """Atomically move ``code`` from ``expected`` to ``new``.

        The comparison and the assignment happen under one lock.  This is the
        single primitive used by all lifecycle transitions.

        If the code is in ``pending`` and its expiry has passed, the store
        atomically retires it as ``revoked`` and rejects the transition.
        Unknown codes are not registered by this primitive.
        """
        expected = AuthorizationCodeState(expected)
        new = AuthorizationCodeState(new)
        if (expected, new) not in _ALLOWED_TRANSITIONS:
            return False
        now = self._clock() if now is None else now
        with self._lock:
            record = self._records.get(code)
            if record is None:
                return False
            if client_id is not None and record.client_id is not None \
                    and record.client_id != client_id:
                return False
            if record.state != expected:
                return False
            if expected == PENDING and new == CONSUMED \
                    and record.expires_at is not None and now >= record.expires_at:
                record.state = REVOKED
                record.updated_at = now
                return False
            record.state = new
            record.updated_at = now
            return True

    # OAuth terminology used elsewhere commonly calls this compare-exchange.
    compare_exchange = compare_and_swap

    def consume(self, code, client_id=None, now=None, create_if_missing=False):
        """Atomically claim a pending code for redemption.

        Unknown codes are rejected by default.  ``create_if_missing=True`` can
        be used by callers that treat this store as the authority even when
        the record was created by another process.
        """
        expected = PENDING
        new = CONSUMED
        now = self._clock() if now is None else now
        with self._lock:
            record = self._records.get(code)
            if record is None:
                if not create_if_missing:
                    return False
                record = _MutableRecord(
                    client_id=client_id,
                    state=PENDING,
                    expires_at=None,
                    now=now,
                    metadata=None,
                )
                self._records[code] = record
            if client_id is not None and record.client_id is not None \
                    and record.client_id != client_id:
                return False
            if record.state != expected:
                return False
            if record.expires_at is not None and now >= record.expires_at:
                record.state = REVOKED
                record.updated_at = now
                return False
            record.state = new
            record.updated_at = now
            return True

    claim = consume

    def release(self, code, client_id=None, now=None):
        """Compensate a failed redemption by moving ``consumed`` to ``pending``."""
        return self.compare_and_swap(
            code, CONSUMED, PENDING, client_id=client_id, now=now,
        )

    compensate = release

    def revoke(self, code, client_id=None, now=None):
        """Move a pending or consumed code to the terminal ``revoked`` state.

        Revocation is authoritative even when the code is not in this store
        yet, so a revoked record is created for unknown codes.
        """
        now = self._clock() if now is None else now
        with self._lock:
            record = self._records.get(code)
            if record is None:
                record = _MutableRecord(
                    client_id=client_id,
                    state=REVOKED,
                    expires_at=None,
                    now=now,
                    metadata=None,
                )
                self._records[code] = record
                return True
            if client_id is not None and record.client_id is not None \
                    and record.client_id != client_id:
                return False
            if record.state not in (PENDING, CONSUMED):
                return False
            record.state = REVOKED
            record.updated_at = now
            return True

    revoke_authorization_code = revoke

    def is_expired(self, code, client_id=None, now=None):
        """Return whether the stored code's absolute expiry has passed."""
        record = self.get(code, client_id=client_id)
        if record is None or record.expires_at is None:
            return False
        now = self._clock() if now is None else now
        return now >= record.expires_at

    def acquire_unregistered(self, code):
        """Mark an unregistered code as being redeemed in this process.

        The legacy compatibility path cannot know the code's persisted state,
        but it can still prevent two simultaneous redemptions in this process.
        The mark is removed once the request completes, so sequential use of
        externally persisted codes keeps the old validate-then-invalidate
        semantics.
        """
        with self._lock:
            if code in self._records or code in self._unregistered_inflight:
                self._unregistered_contended.add(code)
                return False
            self._unregistered_inflight.add(code)
            return True

    def release_unregistered(self, code, committed=False):
        """Release an in-flight mark for an externally persisted code.

        If a concurrent request observed the mark, the code is promoted to
        ``consumed`` after a successful redemption.  That preserves single-use
        semantics for contended codes without changing the legacy behaviour of
        a sequential retry for codes that were never registered here.
        """
        now = self._clock()
        with self._lock:
            self._unregistered_inflight.discard(code)
            contended = code in self._unregistered_contended
            self._unregistered_contended.discard(code)
            if committed and contended:
                record = self._records.get(code)
                if record is None:
                    self._records[code] = _MutableRecord(
                        client_id=None,
                        state=CONSUMED,
                        expires_at=None,
                        now=now,
                        metadata=None,
                    )
                elif record.state == PENDING:
                    record.state = CONSUMED
                    record.updated_at = now

    def discard(self, code, client_id=None):
        """Remove a record.  Primarily useful for tests and cleanup."""
        with self._lock:
            record = self._records.get(code)
            if record is None:
                return False
            if client_id is not None and record.client_id is not None \
                    and record.client_id != client_id:
                return False
            del self._records[code]
            return True

    def clear(self):
        with self._lock:
            self._records.clear()
            self._unregistered_inflight.clear()
            self._unregistered_contended.clear()

    def __len__(self):
        with self._lock:
            return len(self._records)


# The store is in-memory by default, but the shorter name is convenient for
# type annotations in validators that provide a durable implementation.
AuthorizationCodeStore = InMemoryAuthorizationCodeStore
