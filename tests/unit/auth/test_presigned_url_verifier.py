import datetime
from urllib.parse import quote

import botocore.auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from tests import mock, unittest


HOST = 's3.us-east-1.amazonaws.com'
ENDPOINT = f'https://{HOST}'
REGION = 'us-east-1'
SERVICE = 's3'
ACCESS_KEY = 'AKIDLOCALTEST'
SECRET_KEY = 'local-test-secret'
TOKEN = 'local-test-token'


class BaseVerifierTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime.datetime(
            2024, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc
        )
        self.credentials = Credentials(ACCESS_KEY, SECRET_KEY)
        self.clock_patch = mock.patch(
            'botocore.auth.get_current_datetime', return_value=self.now
        )
        self.clock_patch.start()

    def tearDown(self):
        self.clock_patch.stop()

    def presign(
        self,
        url,
        method='GET',
        headers=None,
        credentials=None,
        expires=900,
    ):
        credentials = credentials or self.credentials
        auth = botocore.auth.S3SigV4QueryAuth(
            credentials, SERVICE, REGION, expires=expires
        )
        request = AWSRequest(method=method, url=url, headers=headers or {})
        auth.add_auth(request)
        return request.url

    def verify(self, url, method='GET', headers=None, **kwargs):
        options = {
            'endpoint': ENDPOINT,
            'region': REGION,
            'service': SERVICE,
            'now': self.now,
            'credentials_provider': self.lookup,
        }
        options.update(kwargs)
        if headers is None:
            headers = {'Host': HOST}
        return botocore.auth.verify_s3_presigned_url(
            url, method, headers, **options
        )

    def lookup(self, access_key):
        if access_key == self.credentials.access_key:
            return self.credentials
        return None

    def assert_rejected(self, result, reason=None):
        self.assertFalse(result.allowed)
        self.assertFalse(result)
        if reason is not None:
            self.assertEqual(result.reason, reason)


class TestFixedVectors(BaseVerifierTest):
    def test_aws_documented_presigned_url_vector(self):
        # This URL, secret key, and signature come from the S3 documentation
        # example for query-string authentication.  The expected signature is
        # a fixed value rather than something calculated by the verifier.
        url = (
            'https://examplebucket.s3.amazonaws.com/test.txt'
            '?X-Amz-Algorithm=AWS4-HMAC-SHA256'
            '&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2F'
            'us-east-1%2Fs3%2Faws4_request'
            '&X-Amz-Date=20130524T000000Z'
            '&X-Amz-Expires=86400'
            '&X-Amz-SignedHeaders=host'
            '&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835'
            'f995330da4c265957d157751f604d404'
        )
        credentials = Credentials(
            'AKIAIOSFODNN7EXAMPLE',
            'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        )
        result = botocore.auth.verify_s3_presigned_url(
            url,
            'GET',
            {'Host': 'examplebucket.s3.amazonaws.com'},
            endpoint='https://examplebucket.s3.amazonaws.com',
            region='us-east-1',
            service='s3',
            now=datetime.datetime(
                2013, 5, 24, 0, 10, tzinfo=datetime.timezone.utc
            ),
            credentials_provider=lambda access_key: (
                credentials
                if access_key == credentials.access_key
                else None
            ),
        )
        self.assertTrue(result.allowed)
        self.assertEqual(result.reason, 'ok')

    def test_duplicate_ordinary_query_values_are_all_signed(self):
        path = '/bucket/key'
        timestamp = '20240101T000000Z'
        operation_pairs = [
            ('part', 'two'),
            ('part', 'one'),
            ('empty', ''),
        ]
        auth_pairs = [
            ('X-Amz-Algorithm', 'AWS4-HMAC-SHA256'),
            (
                'X-Amz-Credential',
                f'{ACCESS_KEY}/{timestamp[:8]}/{REGION}/{SERVICE}/'
                'aws4_request',
            ),
            ('X-Amz-Date', timestamp),
            ('X-Amz-Expires', '900'),
            ('X-Amz-SignedHeaders', 'host'),
        ]
        signature = self._reference_signature(
            'GET',
            path,
            operation_pairs + auth_pairs,
            {'host': HOST},
            timestamp,
        )
        query = '&'.join(
            f'{quote(key, safe="-_.~")}={quote(value, safe="-_.~")}'
            for key, value in operation_pairs + auth_pairs
        )
        url = f'{ENDPOINT}{path}?{query}&X-Amz-Signature={signature}'
        result = self.verify(url)
        self.assertTrue(result.allowed, result.message)

    def _reference_signature(
        self, method, path, pairs, headers, timestamp
    ):
        encoded_pairs = sorted(
            (
                quote(name, safe='-_.~'),
                quote(value, safe='-_.~'),
            )
            for name, value in pairs
        )
        query = '&'.join(f'{name}={value}' for name, value in encoded_pairs)
        signed_headers = ';'.join(sorted(headers))
        canonical_headers = ''.join(
            f'{name}:{" ".join(headers[name].split())}\n'
            for name in sorted(headers)
        )
        canonical_request = (
            f'{method}\n{path}\n{query}\n{canonical_headers}\n'
            f'{signed_headers}\nUNSIGNED-PAYLOAD'
        )
        scope = f'{timestamp[:8]}/{REGION}/{SERVICE}/aws4_request'
        string_to_sign = '\n'.join(
            [
                'AWS4-HMAC-SHA256',
                timestamp,
                scope,
                botocore.auth.sha256(
                    canonical_request.encode('utf-8')
                ).hexdigest(),
            ]
        )
        key = _hmac(('AWS4' + SECRET_KEY).encode(), timestamp[:8])
        key = _hmac(key, REGION)
        key = _hmac(key, SERVICE)
        key = _hmac(key, 'aws4_request')
        return _hmac(key, string_to_sign).hex()


def _hmac(key, message):
    import hashlib
    import hmac

    return hmac.new(key, message.encode('utf-8'), hashlib.sha256).digest()


class TestGeneratedRequests(BaseVerifierTest):
    def test_existing_signer_positive_preserves_s3_path(self):
        path = '/bucket/a//b/../c%2Fd'
        url = self.presign(
            f'{ENDPOINT}{path}?prefix=a%20b&delimiter=%2F'
        )
        result = self.verify(url)
        self.assertTrue(result.allowed, result.message)

    def test_method_change_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        result = self.verify(url, method='PUT')
        self.assert_rejected(result, 'signature_mismatch')

    def test_path_change_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        changed = url.replace('/bucket/key', '/bucket/key2')
        result = self.verify(changed)
        self.assert_rejected(result, 'signature_mismatch')

    def test_duplicate_query_added_after_signing_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key?part=one')
        result = self.verify(f'{url}&part=two')
        self.assert_rejected(result, 'signature_mismatch')

    def test_signed_header_change_is_rejected(self):
        url = self.presign(
            f'{ENDPOINT}/bucket/key',
            headers={'Content-Type': 'text/plain'},
        )
        result = self.verify(
            url,
            headers={
                'Host': HOST,
                'Content-Type': 'application/octet-stream',
            },
        )
        self.assert_rejected(result, 'signature_mismatch')

    def test_multivalue_signed_header_is_supported(self):
        url = self.presign(
            f'{ENDPOINT}/bucket/key',
            headers={'X-Amz-Meta-Tag': 'one'},
        )
        result = self.verify(
            url,
            headers={'Host': HOST, 'X-Amz-Meta-Tag': ['one', 'two']},
        )
        self.assert_rejected(result, 'signature_mismatch')
        result = self.verify(
            url,
            headers={'Host': HOST, 'X-Amz-Meta-Tag': ['one']},
        )
        self.assertTrue(result.allowed, result.message)

    def test_scope_and_expected_region_service_must_match(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        self.assert_rejected(
            self.verify(url, region='us-west-2'),
            'credential_region_mismatch',
        )
        changed = url.replace(
            '%2Fs3%2Faws4_request',
            '%2Fs3-object-lambda%2Faws4_request',
            1,
        )
        self.assert_rejected(
            self.verify(changed),
            'credential_service_mismatch',
        )
        self.assert_rejected(
            self.verify(url, service='ec2'), 'unsupported_service'
        )

    def test_credential_date_must_match_amz_date(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        changed = url.replace(
            '%2F20240101%2F', '%2F20240102%2F', 1
        )
        self.assert_rejected(
            self.verify(changed), 'credential_date_mismatch'
        )

    def test_host_must_match_fixed_endpoint(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        self.assert_rejected(
            self.verify(
                url,
                headers={'Host': 'attacker.example.com'},
                endpoint=ENDPOINT,
            ),
            'host_mismatch',
        )


class TestStrictEntry(BaseVerifierTest):
    def test_duplicate_control_parameter_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        result = self.verify(f'{url}&X-Amz-Date=20240101T000000Z')
        self.assert_rejected(result, 'duplicate_control_parameter')

    def test_case_confused_control_parameter_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        changed = url.replace(
            'X-Amz-SignedHeaders=', 'x-amz-signedheaders=', 1
        )
        self.assert_rejected(
            self.verify(changed), 'invalid_control_parameter'
        )
        duplicated = f'{url}&x-amz-date=20240101T000000Z'
        self.assert_rejected(
            self.verify(duplicated), 'duplicate_control_parameter'
        )

    def test_malformed_percent_encoding_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key?prefix=ok')
        result = self.verify(url.replace('prefix=ok', 'prefix=%ZZ'))
        self.assert_rejected(result, 'malformed_percent_encoding')
        changed = url.replace('/bucket/key', '/bucket/%ZZ', 1)
        self.assert_rejected(
            self.verify(changed), 'malformed_percent_encoding'
        )

    def test_authorization_header_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        result = self.verify(
            url,
            headers={
                'Host': HOST,
                'Authorization': 'AWS4-HMAC-SHA256 Credential=x',
            },
        )
        self.assert_rejected(
            result, 'authorization_header_not_allowed'
        )

    def test_signed_headers_must_be_sorted_unique_and_lowercase(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        changed = url.replace(
            'X-Amz-SignedHeaders=host',
            'X-Amz-SignedHeaders=host%3Bhost',
            1,
        )
        self.assert_rejected(
            self.verify(changed), 'duplicate_signed_header'
        )
        changed = url.replace(
            'X-Amz-SignedHeaders=host',
            'X-Amz-SignedHeaders=Host',
            1,
        )
        self.assert_rejected(
            self.verify(changed), 'invalid_signed_headers'
        )

    def test_signed_header_must_have_been_received(self):
        url = self.presign(
            f'{ENDPOINT}/bucket/key',
            headers={'Content-Type': 'text/plain'},
        )
        self.assert_rejected(
            self.verify(url, headers={'Host': HOST}),
            'signed_header_not_received',
        )

    def test_streaming_payload_mode_is_not_supported(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        result = self.verify(
            url,
            headers={
                'Host': HOST,
                'X-Amz-Content-SHA256': (
                    'STREAMING-UNSIGNED-PAYLOAD-TRAILER'
                ),
            },
        )
        self.assert_rejected(result, 'unsupported_payload_mode')


class TestCredentialsAndTime(BaseVerifierTest):
    def test_temporary_credentials_require_and_validate_token(self):
        self.credentials = Credentials(ACCESS_KEY, SECRET_KEY, token=TOKEN)
        url = self.presign(f'{ENDPOINT}/bucket/key')
        result = self.verify(url)
        self.assertTrue(result.allowed, result.message)
        changed = url.replace(
            f'&X-Amz-Security-Token={TOKEN}', '', 1
        )
        self.assert_rejected(
            self.verify(changed), 'missing_security_token'
        )
        changed = url.replace(TOKEN, 'wrong-token', 1)
        self.assert_rejected(
            self.verify(changed), 'security_token_mismatch'
        )

    def test_credentials_without_token_reject_supplied_token(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        result = self.verify(f'{url}&X-Amz-Security-Token={TOKEN}')
        self.assert_rejected(result, 'unexpected_security_token')

    def test_unknown_access_key_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key')
        result = self.verify(url, credentials_provider=lambda key: None)
        self.assert_rejected(result, 'unknown_access_key')

    def test_expiry_boundary_is_rejected(self):
        url = self.presign(f'{ENDPOINT}/bucket/key', expires=900)
        self.now = self.now + datetime.timedelta(seconds=900)
        result = self.verify(url)
        self.assert_rejected(result, 'expired')

    def test_seven_day_limit(self):
        url = self.presign(
            f'{ENDPOINT}/bucket/key', expires=7 * 24 * 60 * 60
        )
        self.assertTrue(self.verify(url).allowed)
        changed = url.replace(
            'X-Amz-Expires=604800', 'X-Amz-Expires=604801', 1
        )
        self.assert_rejected(
            self.verify(changed), 'expires_too_long'
        )

    def test_future_time_uses_explicit_clock_skew(self):
        url = self.presign(f'{ENDPOINT}/bucket/key', expires=3600)
        self.now = self.now - datetime.timedelta(seconds=901)
        self.assert_rejected(self.verify(url), 'clock_skew')
        self.now = self.now + datetime.timedelta(seconds=1)
        result = self.verify(url)
        self.assertTrue(result.allowed, result.message)

    def test_errors_do_not_expose_secret_or_token(self):
        self.credentials = Credentials(ACCESS_KEY, SECRET_KEY, token=TOKEN)
        url = self.presign(f'{ENDPOINT}/bucket/key')
        changed = url.replace('X-Amz-Signature=', 'X-Amz-Signature=0', 1)
        result = self.verify(changed)
        self.assert_rejected(result)
        rendered = f'{result!r} {result.message} {result.to_dict()}'
        self.assertNotIn(SECRET_KEY, rendered)
        self.assertNotIn(TOKEN, rendered)


if __name__ == '__main__':
    unittest.main()
