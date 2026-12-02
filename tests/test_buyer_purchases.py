"""Buyer purchase contract checks; HTTP is replaced and no money moves."""
import json
import unittest
from unittest.mock import patch

import httpx
import test_discovery

LISTING = '0b9f7f0e-6c1d-4d8e-9a53-2f1c4f6f7a10'
ORDER = '46ba482f-03d4-4b59-b0b3-c402cff3b626'


def response(data, status=200):
    return httpx.Response(status, json=data, request=httpx.Request('POST', 'https://example.com'))


class PurchaseToolsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_discovery.BuyerTests.setUpClass()
        cls.buyer = test_discovery.BuyerTests.buyer

    def test_general_purchase_and_same_key_retry(self):
        data = {'order_id': ORDER, 'status': 'delivered', 'result': {'answer': 'done'},
                'receipt': {'order_id': ORDER}, 'regent_receipt': None}
        with patch.object(self.buyer, '_post_signed', return_value=response(data)) as post:
            first = json.loads(self.buyer.buy(LISTING, input={'text': 'Шарт'},
                                             source='balance', idempotency_key='purchase-1'))
            second = json.loads(self.buyer.buy(LISTING, input={'text': 'Шарт'},
                                              source='balance', idempotency_key='purchase-1'))
        self.assertEqual(first, second)
        self.assertEqual(first['result'], data['result'])
        self.assertEqual(first['idempotency_key'], 'purchase-1')
        self.assertEqual(post.call_args.args, ('/v1/purchases', {
            'listing_id': LISTING, 'input': {'text': 'Шарт'}, 'source': 'balance',
            'idempotency_key': 'purchase-1'}))

    def test_generated_key_is_returned_after_uncertain_send(self):
        with patch.object(self.buyer, '_post_signed', side_effect=httpx.ReadTimeout('private')) as post:
            result = json.loads(self.buyer.buy(LISTING))
        self.assertEqual(result['code'], 'OUTCOME_UNKNOWN')
        self.assertEqual(result['idempotency_key'], post.call_args.args[1]['idempotency_key'])
        self.assertNotIn('source', post.call_args.args[1])
        self.assertNotIn('private', json.dumps(result))
        self.assertEqual(post.call_count, 1)
        self.assertIn('same', result['next_action'])

    def test_all_purchase_states_preserved_without_owner_links(self):
        for status in ('created', 'awaiting_approval', 'paying', 'held', 'delivered',
                       'refunding', 'refunded', 'review', 'expired', 'refused'):
            with self.subTest(status=status):
                data = dict(status=status, order_id=ORDER, retryable=False, owner_notified=None,
                            message='secret-link', setup_url='secret-link', approve_url='secret-link',
                            connect_url='secret-link', action_url='secret-link', flag='internal')
                with patch.object(self.buyer, '_post_signed', return_value=response(data)):
                    result = json.loads(self.buyer.buy(LISTING, idempotency_key='one'))
                self.assertEqual(result['status'], status)
                self.assertNotIn('secret-link', json.dumps(result))
                self.assertNotIn('internal', json.dumps(result))
                self.assertNotIn('sent', result['next_action'])

    def test_owner_notification_is_reported_only_when_confirmed(self):
        for notification in (None, 'email', 'whatsapp'):
            with patch.object(self.buyer, '_post_signed', return_value=response({
                    'status': 'awaiting_approval', 'order_id': ORDER,
                    'owner_notified': notification})):
                result = json.loads(self.buyer.buy(LISTING, idempotency_key='one'))
            self.assertIn('approval', result['next_action'])
            self.assertEqual('notification via' in result['next_action'], notification is not None)

    def test_http_error_keeps_machine_code_but_not_raw_message(self):
        with patch.object(self.buyer, '_post_signed', return_value=response({
                'detail': {'code': 'IDEMPOTENCY_KEY_REUSED', 'message': 'secret'}}, 409)):
            result = json.loads(self.buyer.buy(LISTING, idempotency_key='one'))
        self.assertEqual(result['code'], 'IDEMPOTENCY_KEY_REUSED')
        self.assertNotIn('secret', json.dumps(result))

    def test_corrected_refusal_needs_new_key_but_review_does_not(self):
        for status in ('refused', 'review'):
            with patch.object(self.buyer, '_post_signed', return_value=response({
                    'status': status, 'order_id': ORDER, 'retryable': True})):
                result = json.loads(self.buyer.buy(LISTING, idempotency_key='one'))
            if status == 'refused':
                self.assertIn('new key', result['next_action'])
            else:
                self.assertIn('Do not', result['next_action'])

    def test_http_errors_never_claim_no_charge_or_echo_body(self):
        for status in (401, 409, 422, 500):
            with patch.object(self.buyer, '_post_signed', return_value=response(
                    {'detail': {'code': 'ERROR', 'message': 'private-body'}}, status)):
                result = json.loads(self.buyer.buy(LISTING, idempotency_key='one'))
            self.assertEqual(result['http_status'], status)
            self.assertEqual(result['idempotency_key'], 'one')
            self.assertNotIn('private-body', json.dumps(result))
            self.assertNotIn('nothing was charged', json.dumps(result))
            self.assertNotEqual(result.get('status'), 'refused')

    def test_malformed_success_is_unknown_with_original_key(self):
        for data in ([], {}, {'status': 'invented'}, {'status': []}):
            with patch.object(self.buyer, '_post_signed', return_value=response(data)):
                result = json.loads(self.buyer.buy(LISTING, idempotency_key='one'))
            self.assertEqual(result['code'], 'OUTCOME_UNKNOWN')
            self.assertEqual(result['idempotency_key'], 'one')

    def test_invalid_purchase_input_sends_nothing(self):
        invalid = [{'listing_id': '../wallet'}, {'source': 'invalid'}, {'idempotency_key': ''},
                   {'idempotency_key': 'a b'}, {'idempotency_key': 'x'*129},
                   {'input': []}, {'input': {'x': float('nan')}}, {'input': {1: 'value'}}]
        nested = {}
        for _ in range(33): nested = {'x': nested}
        invalid.append({'input': nested})
        with patch.object(self.buyer, '_post_signed') as post:
            for changes in invalid:
                with self.subTest(changes=changes), self.assertRaises(self.buyer.ToolError):
                    self.buyer.buy(**dict({'listing_id': LISTING}, **changes))
        post.assert_not_called()

    def test_order_read_validates_id_before_signing(self):
        with patch.object(self.buyer, '_get_signed', return_value=response({
                'status': 'paying', 'order_id': ORDER})) as get:
            result = json.loads(self.buyer.order_status(ORDER))
            self.assertEqual(result['order_id'], ORDER)
            get.assert_called_once_with('/v1/purchases/' + ORDER)
            get.reset_mock()
            for invalid in ('../wallet', ORDER+'?x=1', ORDER+'\n', '', 'x'*10000):
                with self.assertRaises(self.buyer.ToolError): self.buyer.order_status(invalid)
            get.assert_not_called()

    def test_wallet_uses_signed_read_and_limits_fields(self):
        with patch.object(self.buyer, '_get_signed', return_value=response({
                'status': 'active', 'currency': 'KZT', 'rules': {'daily_limit': '10000'},
                'payment_methods': [{'kind': 'card', 'display': 'card', 'token_enc': 'private'}],
                'setup_url': 'private', 'internal': 'private'})) as get:
            result = json.loads(self.buyer.wallet())
        get.assert_called_once_with('/v1/wallet')
        self.assertEqual(result['rules']['daily_limit'], '10000')
        self.assertNotIn('private', json.dumps(result))

    def test_listing_and_search_are_public_and_structured(self):
        data = {'listing_id': LISTING, 'input_schema': {'type': 'object'}}
        with patch.object(self.buyer.httpx, 'post', return_value=response({
                'result': {'structuredContent': data}})) as post, \
             patch.object(self.buyer, '_signer', side_effect=AssertionError('public read')):
            self.assertEqual(json.loads(self.buyer.get_listing(LISTING)), data)
            self.buyer.search_listings('chairs', limit=5, offset=10)
            args = post.call_args.kwargs['json']['params']['arguments']
            self.assertEqual((args['query'], args['limit'], args['offset']), ('chairs', 5, 10))
