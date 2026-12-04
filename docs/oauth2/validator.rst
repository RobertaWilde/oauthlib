=================
Request Validator
=================

.. autoclass:: oauthlib.oauth2.RequestValidator
    :members:

Authorization code state
========================

``AuthorizationCodeGrant`` registers every code it issues as ``pending`` and
atomically claims it before creating a token. The lifecycle only advances
through compare-and-swap:

``pending``
    The code was issued and has not been redeemed.

``consumed``
    A token request claimed the code. A successful redemption leaves it in
    this state; a failed redemption compensates it back to ``pending``.

``revoked``
    The terminal state. Revoked and expired codes are rejected.

The default :class:`~oauthlib.oauth2.InMemoryAuthorizationCodeStore` is
thread-safe and suitable for a single process. In a multi-process or
multi-host deployment, replace it with a store whose
``compare_and_swap`` is implemented by a conditional database update
(for example ``UPDATE codes SET state = :new WHERE code = :code AND
state = :expected``):

.. code-block:: python

    from oauthlib.oauth2 import AuthorizationCodeGrant

    grant = AuthorizationCodeGrant(
        request_validator=validator,
        authorization_code_store=DatabaseAuthorizationCodeStore(),
    )

The store interface used by the grant is ``register(code, client_id=...,
expires_at=..., metadata=...)``, ``consume(code, create_if_missing=False)``,
``release(code)`` and ``revoke(code)``. ``get(code)`` and
``compare_and_swap(code, expected, new)`` are useful for inspection and
custom transitions. The built-in store also exposes
``claim``/``compensate``/``compare_exchange`` aliases.

.. autoclass:: oauthlib.oauth2.InMemoryAuthorizationCodeStore
    :members:

.. autoclass:: oauthlib.oauth2.AuthorizationCodeState
    :members:
