"""Onboarding and read answers of the buyer connector: what the agent is told to do next.

The agent must not be told something the server did not say (that an e-mail was sent,
that the owner must sign in), must pass the owner link on only when it is the
marketplace's own claim page, must never handle the owner's code itself, and must not
be told to retry what a retry cannot fix. HTTP is replaced; no key leaves the test.
"""
import json
import unittest
from unittest.mock import patch

import httpx
import test_discovery

TOKEN = 'cl_AbCdEf0123456789'


def response(data, status=200):
    return httpx.Response(status, json=data, request=httpx.Request('POST', 'https://example.com'))


def pending(claim_url):
    return {'registration_id': 'reg-1', 'scheme': 'aauth', 'agent_ref': 'https://get4agent.com',
            'name': 'shopper', 'status': 'pending', 'can_spend': True,
            'created_at': '2026-12-03T10:00:00+00:00', 'claim_url': claim_url,
            'next': 'Ask your human to open claim_url, sign in, and approve.'}


class OnboardingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_discovery.BuyerTests.setUpClass()
        cls.buyer = test_discovery.BuyerTests.buyer

    def setup_call(self, reply):
        with patch.object(self.buyer, '_signer', return_value=object()), \
             patch.object(self.buyer, '_post_signed', return_value=reply):
            return json.loads(self.buyer.setup('owner@example.com'))

    def test_setup_passes_on_the_claim_page_and_says_only_what_the_server_said(self):
        result = self.setup_call(response(pending(f'https://get4agent.com/w/claim/{TOKEN}')))
        self.assertEqual(result['claim_url'], f'https://get4agent.com/w/claim/{TOKEN}')
        self.assertEqual(result['status'], 'pending')
        action = result['next_action']
        self.assertIn('owner', action)
        self.assertIn('Never request or submit', action)
        self.assertIn('do not open claim_url yourself', action)
        text = json.dumps(result).lower()
        self.assertNotIn('was sent', text)       # the server does not say whether a mail went
        self.assertNotIn('signed in', text)
        self.assertNotIn('sign in', text)
        self.assertNotIn('agent_ref', result)

    def test_setup_does_not_pass_on_a_link_that_is_not_the_claim_page(self):
        for url in (f'https://evil.example/w/claim/{TOKEN}', f'http://get4agent.com/w/claim/{TOKEN}',
                    f'https://get4agent.com/w/claim/{TOKEN}?next=x',
                    f'https://user:pw@get4agent.com/w/claim/{TOKEN}',
                    f'https://get4agent.com/w/approve/{TOKEN}', 'not a url', None):
            with self.subTest(url=url):
                result = self.setup_call(response(pending(url)))
                self.assertNotIn('claim_url', result)
                self.assertIn('unavailable', result['next_action'])
                self.assertNotIn(TOKEN, json.dumps(result))

    def test_a_refused_registration_keeps_the_servers_code_and_is_not_retried_blindly(self):
        for status, code in ((409, 'KEY_REGISTERED_AS_WEB_BOT_AUTH'), (422, 'EMAIL_INVALID'),
                             (403, 'SHARED_OPERATOR_KEY')):
            with self.subTest(code=code):
                result = self.setup_call(response({'detail': {'code': code, 'message': 'private'}},
                                                  status))
                self.assertEqual(result['code'], code)
                self.assertEqual(result['http_status'], status)
                self.assertNotIn('private', json.dumps(result))
                self.assertNotIn('Retry', result['next_action'])

    def test_status_is_the_same_view_not_the_servers_raw_text(self):
        with patch.object(self.buyer, '_get_signed',
                          return_value=response(pending(f'https://get4agent.com/w/claim/{TOKEN}'))):
            result = json.loads(self.buyer.status())
        self.assertEqual(result['claim_url'], f'https://get4agent.com/w/claim/{TOKEN}')
        self.assertNotIn('next', result)
        self.assertNotIn('sign in', json.dumps(result))
        approved = dict(pending(None), status='approved', how_to_call='POST /v1/purchases …')
        with patch.object(self.buyer, '_get_signed', return_value=response(approved)):
            result = json.loads(self.buyer.status())
        self.assertNotIn('claim_url', result)
        self.assertIn('wallet', result['next_action'])
        for status, code in ((401, 'AUTHENTICATION_REQUIRED'), (404, 'NOT_REGISTERED')):
            with patch.object(self.buyer, '_get_signed', return_value=response({}, status)):
                self.assertEqual(json.loads(self.buyer.status())['code'], code)

    def test_wallet_says_what_to_do_instead_of_retry_later_when_retrying_cannot_help(self):
        with patch.object(self.buyer, '_get_signed', return_value=response({}, 401)):
            result = json.loads(self.buyer.wallet())
        self.assertEqual(result['code'], 'AUTHENTICATION_REQUIRED')
        self.assertIn('setup', result['next_action'])
        self.assertNotIn('Retry', result['next_action'])
        with patch.object(self.buyer, '_get_signed', return_value=response(
                {'detail': {'code': 'AGENT_NOT_APPROVED', 'message': 'private'}}, 403)):
            result = json.loads(self.buyer.wallet())
        self.assertEqual(result['code'], 'AGENT_NOT_APPROVED')
        self.assertIn('status', result['next_action'])
        self.assertNotIn('private', json.dumps(result))
        with patch.object(self.buyer, '_get_signed', return_value=response({}, 503)):
            result = json.loads(self.buyer.wallet())
        self.assertEqual(result['code'], 'WALLET_UNAVAILABLE')
        self.assertIn('later', result['next_action'])

    def test_buy_refused_for_authentication_points_to_status_and_setup(self):
        with patch.object(self.buyer, '_post_signed', return_value=response(
                {'detail': {'code': 'AGENT_TOKEN_REQUIRED', 'message': 'private'}}, 401)):
            result = json.loads(self.buyer.buy('0b9f7f0e-6c1d-4d8e-9a53-2f1c4f6f7a10',
                                               idempotency_key='k-1'))
        self.assertEqual(result['code'], 'AGENT_TOKEN_REQUIRED')
        self.assertIn('status', result['next_action'])
        self.assertIn('setup', result['next_action'])
        self.assertIn('same', result['next_action'])
        self.assertEqual(result['idempotency_key'], 'k-1')


if __name__ == '__main__':
    unittest.main()
