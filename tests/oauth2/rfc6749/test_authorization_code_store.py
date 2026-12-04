# -*- coding: utf-8 -*-
import json
import threading
import time
from unittest import mock

from oauthlib.common import Request
from oauthlib.oauth2 import WebApplicationServer
from oauthlib.oauth2.rfc6749.authorization_code_store import (
    CONSUMED, PENDING, REVOKED,
    InMemoryAuthorizationCodeStore,
)
from oauthlib.oauth2.rfc6749.grant_types import AuthorizationCodeGrant
from oauthlib.oauth2.rfc6749.tokens import BearerToken

from tests.unittest import TestCase


class AuthorizationCodeStoreTest(TestCase):

    def setUp(self):
        self.now = 1000.0
        self.store = InMemoryAuthorizationCodeStore(clock=lambda: self.now)

    def test_three_states_and_cas_progression(self):
        self.store.register('code', client_id='client', expires_at=None)
        self.assertEqual(self.store.get_state('code'), PENDING)

        self.assertTrue(self.store.compare_and_swap('code', PENDING, CONSUMED))
        self.assertEqual(self.store.get_state('code'), CONSUMED)

        # A second compare-and-swap from the old state must fail.
        self.assertFalse(self.store.compare_and_swap('code', PENDING, CONSUMED))
        self.assertEqual(self.store.get_state('code'), CONSUMED)

        self.assertTrue(self.store.compare_and_swap('code', CONSUMED, PENDING))
        self.assertEqual(self.store.get_state('code'), PENDING)

        self.assertTrue(self.store.compare_and_swap('code', PENDING, REVOKED))
        self.assertEqual(self.store.get_state('code'), REVOKED)
        self.assertFalse(self.store.compare_and_swap('code', REVOKED, PENDING))

    def test_consume_is_atomic_and_one_winner(self):
        self.store.register('code')
        results = []
        barrier = threading.Barrier(9)

        def redeem():
            barrier.wait()
            results.append(self.store.consume('code'))

        threads = [threading.Thread(target=redeem) for _ in range(8)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join()

        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 7)
        self.assertEqual(self.store.get_state('code'), CONSUMED)

    def test_failed_redemption_can_be_compensated(self):
        self.store.register('code')
        self.assertTrue(self.store.consume('code'))
        self.assertFalse(self.store.consume('code'))

        self.assertTrue(self.store.release('code'))
        self.assertEqual(self.store.get_state('code'), PENDING)
        self.assertTrue(self.store.consume('code'))

    def test_expired_code_is_rejected_and_retired(self):
        self.store.register('code', expires_at=self.now - 1)
        self.assertFalse(self.store.consume('code'))
        self.assertEqual(self.store.get_state('code'), REVOKED)
        self.assertFalse(self.store.consume('code'))

    def test_revoked_code_is_rejected(self):
        self.store.register('code')
        self.assertTrue(self.store.revoke('code'))
        self.assertEqual(self.store.get_state('code'), REVOKED)
        self.assertFalse(self.store.consume('code'))

    def test_revoke_unknown_code_is_authoritative(self):
        self.assertIsNone(self.store.get_state('unknown'))
        self.assertTrue(self.store.revoke('unknown', client_id='client'))
        self.assertEqual(self.store.get_state('unknown'), REVOKED)
        self.assertFalse(self.store.consume('unknown'))

    def test_client_binding_cas(self):
        self.store.register('code', client_id='client')
        self.assertFalse(self.store.consume('code', client_id='other'))
        self.assertTrue(self.store.consume('code', client_id='client'))

    def test_ten_thousand_concurrent_consumes_under_200ms(self):
        count = 10_000
        for index in range(count):
            self.store.register(str(index))

        barrier = threading.Barrier(9)
        errors = []

        def redeem(offset):
            try:
                barrier.wait()
                for index in range(offset, count, 8):
                    if not self.store.consume(str(index)):
                        errors.append(index)
            except Exception as exc:  # noqa: BLE001  # pragma: no cover
                errors.append(exc)

        started = time.perf_counter()
        threads = [threading.Thread(target=redeem, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join()
        elapsed_ms = (time.perf_counter() - started) * 1000

        self.assertEqual(errors, [])
        self.assertLess(elapsed_ms, 200)


class AuthorizationCodeGrantRedemptionTest(TestCase):

    def setUp(self):
        self.validator = mock.MagicMock()
        self.validator.client_authentication_required.return_value = True
        self.validator.authenticate_client.side_effect = self.set_client
        self.validator.validate_code.side_effect = self.validate_code
        self.validator.confirm_redirect_uri.return_value = True
        self.validator.validate_grant_type.return_value = True
        self.validator.validate_client_id.return_value = True
        self.validator.validate_redirect_uri.return_value = True
        self.validator.validate_response_type.return_value = True
        self.validator.validate_scopes.return_value = True
        self.validator.is_pkce_required.return_value = False
        self.validator.get_code_challenge.return_value = None
        self.validator.is_origin_allowed.return_value = False

        self.grant = AuthorizationCodeGrant(request_validator=self.validator)
        self.bearer = BearerToken(self.validator)

    def set_client(self, request):
        request.client = mock.MagicMock()
        request.client.client_id = request.client_id
        return True

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        request.user = 'user'
        request.scopes = ['hello', 'world']
        return True

    def authorization_request(self):
        request = Request(
            'https://a.b/authorize?client_id=abcdef&response_type=code'
            '&redirect_uri=https%3A%2F%2Fa.b%2Fcb&scope=hello+world')
        request.scopes = ['hello', 'world']
        request.response_mode = 'query'
        return request

    def issue_code(self):
        headers, _body, _status = self.grant.create_authorization_response(
            self.authorization_request(), self.bearer)
        return dict(Request(headers['Location']).uri_query_params)['code']

    def token_request(self, code):
        request = Request(
            'https://a.b/token',
            body=('grant_type=authorization_code&code={}&client_id=abcdef'
                  '&redirect_uri=https%3A%2F%2Fa.b%2Fcb').format(code),
            headers={'Content-Type': 'application/x-www-form-urlencoded'},
        )
        request.scopes = ['hello', 'world']
        return request

    def redeem(self, code):
        return self.grant.create_token_response(
            self.token_request(code), self.bearer)

    def test_same_code_concurrent_redemption_has_one_winner(self):
        code = self.issue_code()
        barrier = threading.Barrier(3)
        responses = []

        def redeem():
            barrier.wait()
            responses.append(self.redeem(code))

        threads = [threading.Thread(target=redeem) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join()

        statuses = sorted(status for _headers, _body, status in responses)
        self.assertEqual(statuses, [200, 400])
        error = next(json.loads(body) for _headers, body, status in responses
                     if status == 400)
        self.assertEqual(error['error'], 'invalid_grant')
        self.assertEqual(
            self.grant.authorization_code_store.get_state(code), CONSUMED)

    def test_failure_during_redemption_compensates_code(self):
        code = self.issue_code()
        self.validator.save_token.side_effect = RuntimeError('crash before commit')

        with self.assertRaises(RuntimeError):
            self.redeem(code)
        self.assertEqual(
            self.grant.authorization_code_store.get_state(code), PENDING)

        self.validator.save_token.side_effect = None
        _headers, body, status = self.redeem(code)
        self.assertEqual(status, 200)
        self.assertIn('access_token', json.loads(body))
        self.assertEqual(
            self.grant.authorization_code_store.get_state(code), CONSUMED)

    def test_expired_code_is_rejected(self):
        code = self.issue_code()
        self.grant.authorization_code_store.register(
            code, client_id='abcdef', expires_at=time.time() - 1)

        _headers, body, status = self.redeem(code)
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)['error'], 'invalid_grant')
        self.assertEqual(
            self.grant.authorization_code_store.get_state(code), REVOKED)

    def test_revoked_code_is_rejected(self):
        code = self.issue_code()
        self.assertTrue(self.grant.revoke_authorization_code('abcdef', code))

        _headers, body, status = self.redeem(code)
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)['error'], 'invalid_grant')
        self.assertEqual(
            self.grant.authorization_code_store.get_state(code), REVOKED)

    def test_legacy_unregistered_code_still_redeems(self):
        # Existing validators may persist codes outside oauthlib.  Those codes
        # are unknown to the in-process store and keep the legacy behaviour.
        _headers, body, status = self.redeem('legacy-code')
        self.assertEqual(status, 200)
        self.assertIn('access_token', json.loads(body))

    def test_legacy_unregistered_code_blocks_concurrent_duplicate(self):
        barrier = threading.Barrier(3)
        responses = []
        self.validator.save_token.side_effect = lambda *args, **kwargs: time.sleep(0.02)

        def redeem():
            barrier.wait()
            responses.append(self.redeem('legacy-code'))

        threads = [threading.Thread(target=redeem) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join()

        statuses = sorted(status for _headers, _body, status in responses)
        self.assertEqual(statuses, [200, 400])
        self.assertEqual(
            self.grant.authorization_code_store.get_state('legacy-code'), CONSUMED)


class PreconfiguredServerStoreTest(TestCase):

    def test_server_accepts_custom_store(self):
        store = InMemoryAuthorizationCodeStore()
        validator = mock.MagicMock()
        server = WebApplicationServer(
            validator, authorization_code_store=store)
        self.assertIs(server.auth_grant.authorization_code_store, store)
