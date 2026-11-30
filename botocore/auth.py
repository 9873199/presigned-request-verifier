# Copyright (c) 2012-2013 Mitch Garnaat http://garnaat.org/
# Copyright 2012-2014 Amazon.com, Inc. or its affiliates. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License"). You
# may not use this file except in compliance with the License. A copy of
# the License is located at
#
# http://aws.amazon.com/apache2.0/
#
# or in the "license" file accompanying this file. This file is
# distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF
# ANY KIND, either express or implied. See the License for the specific
# language governing permissions and limitations under the License.
import base64
import calendar
import datetime
import functools
import hmac
import json
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime as _Datetime
from datetime import timedelta as _Timedelta
from datetime import timezone as _timezone
from email.utils import formatdate
from hashlib import sha1, sha256
from operator import itemgetter

from botocore.compat import (
    HAS_CRT,
    MD5_AVAILABLE,  # noqa: F401
    HTTPHeaders,
    encodebytes,
    ensure_unicode,
    get_current_datetime,
    parse_qs,
    quote,
    quote_from_bytes,
    unquote,
    unquote_to_bytes,
    urlsplit,
    urlunsplit,
)
from botocore.exceptions import (
    InvalidEndpointConfigurationError,
    NoAuthTokenError,
    NoCredentialsError,
    UnknownSignatureVersionError,
    UnsupportedSignatureVersionError,
)
from botocore.utils import (
    is_valid_ipv6_endpoint_url,
    normalize_url_path,
    percent_encode_sequence,
)

logger = logging.getLogger(__name__)

_UTC = _timezone.utc


EMPTY_SHA256_HASH = (
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
)
# This is the buffer size used when calculating sha256 checksums.
# Experimenting with various buffer sizes showed that this value generally
# gave the best result (in terms of performance).
PAYLOAD_BUFFER = 1024 * 1024
ISO8601 = '%Y-%m-%dT%H:%M:%SZ'
SIGV4_TIMESTAMP = '%Y%m%dT%H%M%SZ'
SIGNED_HEADERS_BLACKLIST = [
    'baggage',
    'connection',
    'expect',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'traceparent',
    'tracestate',
    'trailer',
    'transfer-encoding',
    'upgrade',
    'user-agent',
    'x-amzn-trace-id',
]
UNSIGNED_PAYLOAD = 'UNSIGNED-PAYLOAD'
STREAMING_UNSIGNED_PAYLOAD_TRAILER = 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'


def _host_from_url(url):
    # Given URL, derive value for host header. Ensure that value:
    # 1) is lowercase
    # 2) excludes port, if it was the default port
    # 3) excludes userinfo
    url_parts = urlsplit(url)
    host = url_parts.hostname  # urlsplit's hostname is always lowercase
    if is_valid_ipv6_endpoint_url(url):
        host = f'[{host}]'
    default_ports = {
        'http': 80,
        'https': 443,
    }
    if url_parts.port is not None:
        if url_parts.port != default_ports.get(url_parts.scheme):
            host = f'{host}:{url_parts.port}'
    return host


def _get_body_as_dict(request):
    # For query services, request.data is form-encoded and is already a
    # dict, but for other services such as rest-json it could be a json
    # string or bytes. In those cases we attempt to load the data as a
    # dict.
    data = request.data
    if isinstance(data, bytes):
        data = json.loads(data.decode('utf-8'))
    elif isinstance(data, str):
        data = json.loads(data)
    return data


class BaseSigner:
    REQUIRES_REGION = False
    REQUIRES_TOKEN = False

    def add_auth(self, request):
        raise NotImplementedError("add_auth")


class TokenSigner(BaseSigner):
    REQUIRES_TOKEN = True
    """
    Signers that expect an authorization token to perform the authorization
    """

    def __init__(self, auth_token):
        self.auth_token = auth_token


class SigV2Auth(BaseSigner):
    """
    Sign a request with Signature V2.
    """

    def __init__(self, credentials):
        self.credentials = credentials

    def calc_signature(self, request, params):
        logger.debug("Calculating signature using v2 auth.")
        split = urlsplit(request.url)
        path = split.path
        if len(path) == 0:
            path = '/'
        string_to_sign = f"{request.method}\n{split.netloc}\n{path}\n"
        lhmac = hmac.new(
            self.credentials.secret_key.encode("utf-8"), digestmod=sha256
        )
        pairs = []
        for key in sorted(params):
            # Any previous signature should not be a part of this
            # one, so we skip that particular key. This prevents
            # issues during retries.
            if key == 'Signature':
                continue
            value = str(params[key])
            quoted_key = quote(key.encode('utf-8'), safe='')
            quoted_value = quote(value.encode('utf-8'), safe='-_~')
            pairs.append(f'{quoted_key}={quoted_value}')
        qs = '&'.join(pairs)
        string_to_sign += qs
        logger.debug('String to sign: %s', string_to_sign)
        lhmac.update(string_to_sign.encode('utf-8'))
        b64 = base64.b64encode(lhmac.digest()).strip().decode('utf-8')
        return (qs, b64)

    def add_auth(self, request):
        # The auth handler is the last thing called in the
        # preparation phase of a prepared request.
        # Because of this we have to parse the query params
        # from the request body so we can update them with
        # the sigv2 auth params.
        if self.credentials is None:
            raise NoCredentialsError()
        if request.data:
            # POST
            params = request.data
        else:
            # GET
            params = request.params
        params['AWSAccessKeyId'] = self.credentials.access_key
        params['SignatureVersion'] = '2'
        params['SignatureMethod'] = 'HmacSHA256'
        params['Timestamp'] = time.strftime(ISO8601, time.gmtime())
        if self.credentials.token:
            params['SecurityToken'] = self.credentials.token
        qs, signature = self.calc_signature(request, params)
        params['Signature'] = signature
        return request


class SigV3Auth(BaseSigner):
    def __init__(self, credentials):
        self.credentials = credentials

    def add_auth(self, request):
        if self.credentials is None:
            raise NoCredentialsError()
        if 'Date' in request.headers:
            del request.headers['Date']
        request.headers['Date'] = formatdate(usegmt=True)
        if self.credentials.token:
            if 'X-Amz-Security-Token' in request.headers:
                del request.headers['X-Amz-Security-Token']
            request.headers['X-Amz-Security-Token'] = self.credentials.token
        new_hmac = hmac.new(
            self.credentials.secret_key.encode('utf-8'), digestmod=sha256
        )
        new_hmac.update(request.headers['Date'].encode('utf-8'))
        encoded_signature = encodebytes(new_hmac.digest()).strip()
        signature = (
            f"AWS3-HTTPS AWSAccessKeyId={self.credentials.access_key},"
            f"Algorithm=HmacSHA256,Signature={encoded_signature.decode('utf-8')}"
        )
        if 'X-Amzn-Authorization' in request.headers:
            del request.headers['X-Amzn-Authorization']
        request.headers['X-Amzn-Authorization'] = signature


class SigV4Auth(BaseSigner):
    """
    Sign a request with Signature V4.
    """

    REQUIRES_REGION = True

    def __init__(self, credentials, service_name, region_name):
        self.credentials = credentials
        # We initialize these value here so the unit tests can have
        # valid values.  But these will get overriden in ``add_auth``
        # later for real requests.
        self._region_name = region_name
        self._service_name = service_name

    def _sign(self, key, msg, hex=False):
        if hex:
            sig = hmac.new(key, msg.encode('utf-8'), sha256).hexdigest()
        else:
            sig = hmac.new(key, msg.encode('utf-8'), sha256).digest()
        return sig

    def headers_to_sign(self, request):
        """
        Select the headers from the request that need to be included
        in the StringToSign.
        """
        header_map = HTTPHeaders()
        for name, value in request.headers.items():
            lname = name.lower()
            if lname not in SIGNED_HEADERS_BLACKLIST:
                header_map[lname] = value
        if 'host' not in header_map:
            # TODO: We should set the host ourselves, instead of relying on our
            # HTTP client to set it for us.
            header_map['host'] = _host_from_url(request.url)
        return header_map

    def canonical_query_string(self, request):
        # The query string can come from two parts.  One is the
        # params attribute of the request.  The other is from the request
        # url (in which case we have to re-split the url into its components
        # and parse out the query string component).
        if request.params:
            return self._canonical_query_string_params(request.params)
        else:
            return self._canonical_query_string_url(urlsplit(request.url))

    def _canonical_query_string_params(self, params):
        # [(key, value), (key2, value2)]
        key_val_pairs = []
        if isinstance(params, Mapping):
            params = params.items()
        for key, value in params:
            key_val_pairs.append(
                (quote(key, safe='-_.~'), quote(str(value), safe='-_.~'))
            )
        sorted_key_vals = []
        # Sort by the URI-encoded key names, and in the case of
        # repeated keys, then sort by the value.
        for key, value in sorted(key_val_pairs):
            sorted_key_vals.append(f'{key}={value}')
        canonical_query_string = '&'.join(sorted_key_vals)
        return canonical_query_string

    def _canonical_query_string_url(self, parts):
        canonical_query_string = ''
        if parts.query:
            # [(key, value), (key2, value2)]
            key_val_pairs = []
            for pair in parts.query.split('&'):
                key, _, value = pair.partition('=')
                key_val_pairs.append((key, value))
            sorted_key_vals = []
            # Sort by the URI-encoded key names, and in the case of
            # repeated keys, then sort by the value.
            for key, value in sorted(key_val_pairs):
                sorted_key_vals.append(f'{key}={value}')
            canonical_query_string = '&'.join(sorted_key_vals)
        return canonical_query_string

    def canonical_headers(self, headers_to_sign):
        """
        Return the headers that need to be included in the StringToSign
        in their canonical form by converting all header keys to lower
        case, sorting them in alphabetical order and then joining
        them into a string, separated by newlines.
        """
        headers = []
        sorted_header_names = sorted(set(headers_to_sign))
        for key in sorted_header_names:
            value = ','.join(
                self._header_value(v) for v in headers_to_sign.get_all(key)
            )
            headers.append(f'{key}:{ensure_unicode(value)}')
        return '\n'.join(headers)

    def _header_value(self, value):
        # From the sigv4 docs:
        # Lowercase(HeaderName) + ':' + Trimall(HeaderValue)
        #
        # The Trimall function removes excess white space before and after
        # values, and converts sequential spaces to a single space.
        return ' '.join(value.split())

    def signed_headers(self, headers_to_sign):
        headers = sorted(n.lower().strip() for n in set(headers_to_sign))
        return ';'.join(headers)

    def _is_streaming_checksum_payload(self, request):
        checksum_context = request.context.get('checksum', {})
        algorithm = checksum_context.get('request_algorithm')
        return isinstance(algorithm, dict) and algorithm.get('in') == 'trailer'

    def payload(self, request):
        if self._is_streaming_checksum_payload(request):
            return STREAMING_UNSIGNED_PAYLOAD_TRAILER
        elif not self._should_sha256_sign_payload(request):
            # When payload signing is disabled, we use this static string in
            # place of the payload checksum.
            return UNSIGNED_PAYLOAD
        request_body = request.body
        if request_body and hasattr(request_body, 'seek'):
            position = request_body.tell()
            read_chunksize = functools.partial(
                request_body.read, PAYLOAD_BUFFER
            )
            checksum = sha256()
            for chunk in iter(read_chunksize, b''):
                checksum.update(chunk)
            hex_checksum = checksum.hexdigest()
            request_body.seek(position)
            return hex_checksum
        elif request_body:
            # The request serialization has ensured that
            # request.body is a bytes() type.
            return sha256(request_body).hexdigest()
        else:
            return EMPTY_SHA256_HASH

    def _should_sha256_sign_payload(self, request):
        # Payloads will always be signed over insecure connections.
        if not request.url.startswith('https'):
            return True

        # Certain operations may have payload signing disabled by default.
        # Since we don't have access to the operation model, we pass in this
        # bit of metadata through the request context.
        return request.context.get('payload_signing_enabled', True)

    def canonical_request(self, request):
        cr = [request.method.upper()]
        path = self._normalize_url_path(urlsplit(request.url).path)
        cr.append(path)
        cr.append(self.canonical_query_string(request))
        headers_to_sign = self.headers_to_sign(request)
        cr.append(self.canonical_headers(headers_to_sign) + '\n')
        cr.append(self.signed_headers(headers_to_sign))
        if 'X-Amz-Content-SHA256' in request.headers:
            body_checksum = request.headers['X-Amz-Content-SHA256']
        else:
            body_checksum = self.payload(request)
        cr.append(body_checksum)
        return '\n'.join(cr)

    def _normalize_url_path(self, path):
        normalized_path = quote(normalize_url_path(path), safe='/~')
        return normalized_path

    def scope(self, request):
        scope = [self.credentials.access_key]
        scope.append(request.context['timestamp'][0:8])
        scope.append(self._region_name)
        scope.append(self._service_name)
        scope.append('aws4_request')
        return '/'.join(scope)

    def credential_scope(self, request):
        scope = []
        scope.append(request.context['timestamp'][0:8])
        scope.append(self._region_name)
        scope.append(self._service_name)
        scope.append('aws4_request')
        return '/'.join(scope)

    def string_to_sign(self, request, canonical_request):
        """
        Return the canonical StringToSign as well as a dict
        containing the original version of all headers that
        were included in the StringToSign.
        """
        sts = ['AWS4-HMAC-SHA256']
        sts.append(request.context['timestamp'])
        sts.append(self.credential_scope(request))
        sts.append(sha256(canonical_request.encode('utf-8')).hexdigest())
        return '\n'.join(sts)

    def signature(self, string_to_sign, request):
        key = self.credentials.secret_key
        k_date = self._sign(
            (f"AWS4{key}").encode(), request.context["timestamp"][0:8]
        )
        k_region = self._sign(k_date, self._region_name)
        k_service = self._sign(k_region, self._service_name)
        k_signing = self._sign(k_service, 'aws4_request')
        return self._sign(k_signing, string_to_sign, hex=True)

    def add_auth(self, request):
        if self.credentials is None:
            raise NoCredentialsError()
        datetime_now = get_current_datetime()
        request.context['timestamp'] = datetime_now.strftime(SIGV4_TIMESTAMP)
        # This could be a retry.  Make sure the previous
        # authorization header is removed first.
        self._modify_request_before_signing(request)
        canonical_request = self.canonical_request(request)
        logger.debug("Calculating signature using v4 auth.")
        logger.debug('CanonicalRequest:\n%s', canonical_request)
        string_to_sign = self.string_to_sign(request, canonical_request)
        logger.debug('StringToSign:\n%s', string_to_sign)
        signature = self.signature(string_to_sign, request)
        logger.debug('Signature:\n%s', signature)

        self._inject_signature_to_request(request, signature)

    def _inject_signature_to_request(self, request, signature):
        auth_str = [f'AWS4-HMAC-SHA256 Credential={self.scope(request)}']
        headers_to_sign = self.headers_to_sign(request)
        auth_str.append(
            f"SignedHeaders={self.signed_headers(headers_to_sign)}"
        )
        auth_str.append(f'Signature={signature}')
        request.headers['Authorization'] = ', '.join(auth_str)
        return request

    def _modify_request_before_signing(self, request):
        if 'Authorization' in request.headers:
            del request.headers['Authorization']
        self._set_necessary_date_headers(request)
        if self.credentials.token:
            if 'X-Amz-Security-Token' in request.headers:
                del request.headers['X-Amz-Security-Token']
            request.headers['X-Amz-Security-Token'] = self.credentials.token

        if not request.context.get('payload_signing_enabled', True):
            if 'X-Amz-Content-SHA256' in request.headers:
                del request.headers['X-Amz-Content-SHA256']
            request.headers['X-Amz-Content-SHA256'] = UNSIGNED_PAYLOAD

    def _set_necessary_date_headers(self, request):
        # The spec allows for either the Date _or_ the X-Amz-Date value to be
        # used so we check both.  If there's a Date header, we use the date
        # header.  Otherwise we use the X-Amz-Date header.
        if 'Date' in request.headers:
            del request.headers['Date']
            datetime_timestamp = datetime.datetime.strptime(
                request.context['timestamp'], SIGV4_TIMESTAMP
            )
            request.headers['Date'] = formatdate(
                int(calendar.timegm(datetime_timestamp.timetuple()))
            )
            if 'X-Amz-Date' in request.headers:
                del request.headers['X-Amz-Date']
        else:
            if 'X-Amz-Date' in request.headers:
                del request.headers['X-Amz-Date']
            request.headers['X-Amz-Date'] = request.context['timestamp']


class S3SigV4Auth(SigV4Auth):
    def _modify_request_before_signing(self, request):
        super()._modify_request_before_signing(request)
        if 'X-Amz-Content-SHA256' in request.headers:
            del request.headers['X-Amz-Content-SHA256']

        request.headers['X-Amz-Content-SHA256'] = self.payload(request)

    def _should_sha256_sign_payload(self, request):
        # S3 allows optional body signing, so to minimize the performance
        # impact, we opt to not SHA256 sign the body on streaming uploads,
        # provided that we're on https.
        client_config = request.context.get('client_config')
        s3_config = getattr(client_config, 's3', None)

        # The config could be None if it isn't set, or if the customer sets it
        # to None.
        if s3_config is None:
            s3_config = {}

        # The explicit configuration takes precedence over any implicit
        # configuration.
        sign_payload = s3_config.get('payload_signing_enabled', None)
        if sign_payload is not None:
            return sign_payload

        # We require that both a checksum be present and https be enabled
        # to implicitly disable body signing. The combination of TLS and
        # a checksum is sufficiently secure and durable for us to be
        # confident in the request without body signing.
        checksum_header = 'Content-MD5'
        checksum_context = request.context.get('checksum', {})
        algorithm = checksum_context.get('request_algorithm')
        if isinstance(algorithm, dict) and algorithm.get('in') == 'header':
            checksum_header = algorithm['name']
        if (
            not request.url.startswith("https")
            or checksum_header not in request.headers
        ):
            return True

        # If the input is streaming we disable body signing by default.
        if request.context.get('has_streaming_input', False):
            return False

        # If the S3-specific checks had no results, delegate to the generic
        # checks.
        return super()._should_sha256_sign_payload(request)

    def _normalize_url_path(self, path):
        # For S3, we do not normalize the path.
        return path


class S3ExpressAuth(S3SigV4Auth):
    REQUIRES_IDENTITY_CACHE = True

    def __init__(
        self, credentials, service_name, region_name, *, identity_cache
    ):
        super().__init__(credentials, service_name, region_name)
        self._identity_cache = identity_cache

    def add_auth(self, request):
        super().add_auth(request)

    def _modify_request_before_signing(self, request):
        super()._modify_request_before_signing(request)
        if 'x-amz-s3session-token' not in request.headers:
            request.headers['x-amz-s3session-token'] = self.credentials.token
        # S3Express does not support STS' X-Amz-Security-Token
        if 'X-Amz-Security-Token' in request.headers:
            del request.headers['X-Amz-Security-Token']


class S3ExpressPostAuth(S3ExpressAuth):
    REQUIRES_IDENTITY_CACHE = True

    def add_auth(self, request):
        datetime_now = get_current_datetime()
        request.context['timestamp'] = datetime_now.strftime(SIGV4_TIMESTAMP)

        fields = {}
        if request.context.get('s3-presign-post-fields', None) is not None:
            fields = request.context['s3-presign-post-fields']

        policy = {}
        conditions = []
        if request.context.get('s3-presign-post-policy', None) is not None:
            policy = request.context['s3-presign-post-policy']
            if policy.get('conditions', None) is not None:
                conditions = policy['conditions']

        policy['conditions'] = conditions

        fields['x-amz-algorithm'] = 'AWS4-HMAC-SHA256'
        fields['x-amz-credential'] = self.scope(request)
        fields['x-amz-date'] = request.context['timestamp']

        conditions.append({'x-amz-algorithm': 'AWS4-HMAC-SHA256'})
        conditions.append({'x-amz-credential': self.scope(request)})
        conditions.append({'x-amz-date': request.context['timestamp']})

        if self.credentials.token is not None:
            fields['X-Amz-S3session-Token'] = self.credentials.token
            conditions.append(
                {'X-Amz-S3session-Token': self.credentials.token}
            )

        # Dump the base64 encoded policy into the fields dictionary.
        fields['policy'] = base64.b64encode(
            json.dumps(policy).encode('utf-8')
        ).decode('utf-8')

        fields['x-amz-signature'] = self.signature(fields['policy'], request)

        request.context['s3-presign-post-fields'] = fields
        request.context['s3-presign-post-policy'] = policy


class S3ExpressQueryAuth(S3ExpressAuth):
    DEFAULT_EXPIRES = 300
    REQUIRES_IDENTITY_CACHE = True

    def __init__(
        self,
        credentials,
        service_name,
        region_name,
        *,
        identity_cache,
        expires=DEFAULT_EXPIRES,
    ):
        super().__init__(
            credentials,
            service_name,
            region_name,
            identity_cache=identity_cache,
        )
        self._expires = expires

    def _modify_request_before_signing(self, request):
        # We automatically set this header, so if it's the auto-set value we
        # want to get rid of it since it doesn't make sense for presigned urls.
        content_type = request.headers.get('content-type')
        blocklisted_content_type = (
            'application/x-www-form-urlencoded; charset=utf-8'
        )
        if content_type == blocklisted_content_type:
            del request.headers['content-type']

        # Note that we're not including X-Amz-Signature.
        # From the docs: "The Canonical Query String must include all the query
        # parameters from the preceding table except for X-Amz-Signature.
        signed_headers = self.signed_headers(self.headers_to_sign(request))

        auth_params = {
            'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
            'X-Amz-Credential': self.scope(request),
            'X-Amz-Date': request.context['timestamp'],
            'X-Amz-Expires': self._expires,
            'X-Amz-SignedHeaders': signed_headers,
        }
        if self.credentials.token is not None:
            auth_params['X-Amz-S3session-Token'] = self.credentials.token
        # Now parse the original query string to a dict, inject our new query
        # params, and serialize back to a query string.
        url_parts = urlsplit(request.url)
        # parse_qs makes each value a list, but in our case we know we won't
        # have repeated keys so we know we have single element lists which we
        # can convert back to scalar values.
        query_string_parts = parse_qs(url_parts.query, keep_blank_values=True)
        query_dict = {k: v[0] for k, v in query_string_parts.items()}

        if request.params:
            query_dict.update(request.params)
            request.params = {}
        # The spec is particular about this.  It *has* to be:
        # https://<endpoint>?<operation params>&<auth params>
        # You can't mix the two types of params together, i.e just keep doing
        # new_query_params.update(op_params)
        # new_query_params.update(auth_params)
        # percent_encode_sequence(new_query_params)
        operation_params = ''
        if request.data:
            # We also need to move the body params into the query string. To
            # do this, we first have to convert it to a dict.
            query_dict.update(_get_body_as_dict(request))
            request.data = ''
        if query_dict:
            operation_params = percent_encode_sequence(query_dict) + '&'
        new_query_string = (
            f"{operation_params}{percent_encode_sequence(auth_params)}"
        )
        # url_parts is a tuple (and therefore immutable) so we need to create
        # a new url_parts with the new query string.
        # <part>   - <index>
        # scheme   - 0
        # netloc   - 1
        # path     - 2
        # query    - 3  <-- we're replacing this.
        # fragment - 4
        p = url_parts
        new_url_parts = (p[0], p[1], p[2], new_query_string, p[4])
        request.url = urlunsplit(new_url_parts)

    def _inject_signature_to_request(self, request, signature):
        # Rather than calculating an "Authorization" header, for the query
        # param quth, we just append an 'X-Amz-Signature' param to the end
        # of the query string.
        request.url += f'&X-Amz-Signature={signature}'

    def _normalize_url_path(self, path):
        # For S3, we do not normalize the path.
        return path

    def payload(self, request):
        # From the doc link above:
        # "You don't include a payload hash in the Canonical Request, because
        # when you create a presigned URL, you don't know anything about the
        # payload. Instead, you use a constant string "UNSIGNED-PAYLOAD".
        return UNSIGNED_PAYLOAD


class SigV4QueryAuth(SigV4Auth):
    DEFAULT_EXPIRES = 3600

    def __init__(
        self, credentials, service_name, region_name, expires=DEFAULT_EXPIRES
    ):
        super().__init__(credentials, service_name, region_name)
        self._expires = expires

    def _modify_request_before_signing(self, request):
        # We automatically set this header, so if it's the auto-set value we
        # want to get rid of it since it doesn't make sense for presigned urls.
        content_type = request.headers.get('content-type')
        blacklisted_content_type = (
            'application/x-www-form-urlencoded; charset=utf-8'
        )
        if content_type == blacklisted_content_type:
            del request.headers['content-type']

        # Note that we're not including X-Amz-Signature.
        # From the docs: "The Canonical Query String must include all the query
        # parameters from the preceding table except for X-Amz-Signature.
        signed_headers = self.signed_headers(self.headers_to_sign(request))

        auth_params = {
            'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
            'X-Amz-Credential': self.scope(request),
            'X-Amz-Date': request.context['timestamp'],
            'X-Amz-Expires': self._expires,
            'X-Amz-SignedHeaders': signed_headers,
        }
        if self.credentials.token is not None:
            auth_params['X-Amz-Security-Token'] = self.credentials.token
        # Now parse the original query string to a dict, inject our new query
        # params, and serialize back to a query string.
        url_parts = urlsplit(request.url)
        # parse_qs makes each value a list, but in our case we know we won't
        # have repeated keys so we know we have single element lists which we
        # can convert back to scalar values.
        query_string_parts = parse_qs(url_parts.query, keep_blank_values=True)
        query_dict = {k: v[0] for k, v in query_string_parts.items()}

        if request.params:
            query_dict.update(request.params)
            request.params = {}
        # The spec is particular about this.  It *has* to be:
        # https://<endpoint>?<operation params>&<auth params>
        # You can't mix the two types of params together, i.e just keep doing
        # new_query_params.update(op_params)
        # new_query_params.update(auth_params)
        # percent_encode_sequence(new_query_params)
        operation_params = ''
        if request.data:
            # We also need to move the body params into the query string. To
            # do this, we first have to convert it to a dict.
            query_dict.update(_get_body_as_dict(request))
            request.data = ''
        if query_dict:
            operation_params = percent_encode_sequence(query_dict) + '&'
        new_query_string = (
            f"{operation_params}{percent_encode_sequence(auth_params)}"
        )
        # url_parts is a tuple (and therefore immutable) so we need to create
        # a new url_parts with the new query string.
        # <part>   - <index>
        # scheme   - 0
        # netloc   - 1
        # path     - 2
        # query    - 3  <-- we're replacing this.
        # fragment - 4
        p = url_parts
        new_url_parts = (p[0], p[1], p[2], new_query_string, p[4])
        request.url = urlunsplit(new_url_parts)

    def _inject_signature_to_request(self, request, signature):
        # Rather than calculating an "Authorization" header, for the query
        # param quth, we just append an 'X-Amz-Signature' param to the end
        # of the query string.
        request.url += f'&X-Amz-Signature={signature}'


class S3SigV4QueryAuth(SigV4QueryAuth):
    """S3 SigV4 auth using query parameters.

    This signer will sign a request using query parameters and signature
    version 4, i.e a "presigned url" signer.

    Based off of:

    http://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html

    """

    def _normalize_url_path(self, path):
        # For S3, we do not normalize the path.
        return path

    def payload(self, request):
        # From the doc link above:
        # "You don't include a payload hash in the Canonical Request, because
        # when you create a presigned URL, you don't know anything about the
        # payload. Instead, you use a constant string "UNSIGNED-PAYLOAD".
        return UNSIGNED_PAYLOAD


S3_PRESIGN_MAX_EXPIRES = 7 * 24 * 60 * 60
S3_PRESIGN_DEFAULT_CLOCK_SKEW = 15 * 60
S3_MAX_PRESIGN_EXPIRES = S3_PRESIGN_MAX_EXPIRES
DEFAULT_PRESIGN_CLOCK_SKEW = S3_PRESIGN_DEFAULT_CLOCK_SKEW

_CONTROL_QUERY_PARAMETERS = {
    'x-amz-algorithm': 'X-Amz-Algorithm',
    'x-amz-credential': 'X-Amz-Credential',
    'x-amz-date': 'X-Amz-Date',
    'x-amz-expires': 'X-Amz-Expires',
    'x-amz-security-token': 'X-Amz-Security-Token',
    'x-amz-signedheaders': 'X-Amz-SignedHeaders',
    'x-amz-signature': 'X-Amz-Signature',
}
_HEX_DIGITS = frozenset('0123456789abcdefABCDEF')


@dataclass(frozen=True)
class PresignedUrlVerificationResult:
    """The structured result of verifying a presigned URL.

    ``reason`` is a stable, machine-readable code.  ``message`` is a safe
    human-readable explanation and never contains a secret key or security
    token.
    """

    allowed: bool
    reason: str
    message: str

    @property
    def valid(self):
        return self.allowed

    @property
    def is_valid(self):
        return self.allowed

    @property
    def ok(self):
        return self.allowed

    @property
    def success(self):
        return self.allowed

    @property
    def passed(self):
        return self.allowed

    @property
    def code(self):
        return self.reason

    @property
    def error(self):
        return None if self.allowed else self.reason

    @property
    def error_code(self):
        return self.reason

    @property
    def error_message(self):
        return self.message

    def __bool__(self):
        return self.allowed

    def __getitem__(self, key):
        if key in (
            'allowed',
            'valid',
            'is_valid',
            'ok',
            'success',
            'passed',
            'reason',
            'code',
            'error',
            'error_code',
            'message',
            'error_message',
        ):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def to_dict(self):
        return {
            'allowed': self.allowed,
            'valid': self.allowed,
            'reason': self.reason,
            'message': self.message,
        }


S3PresignedUrlVerificationResult = PresignedUrlVerificationResult
VerificationResult = PresignedUrlVerificationResult


class _PresignedUrlError(Exception):
    def __init__(self, reason, message):
        self.reason = reason
        self.message = message
        super().__init__(message)


def _verification_error(reason, message):
    raise _PresignedUrlError(reason, message)


def _validate_percent_encoding(value, label):
    index = 0
    while index < len(value):
        if value[index] == '%':
            if (
                index + 2 >= len(value)
                or value[index + 1] not in _HEX_DIGITS
                or value[index + 2] not in _HEX_DIGITS
            ):
                _verification_error(
                    'malformed_percent_encoding',
                    f'{label} contains an invalid percent-encoding.',
                )
            index += 3
        else:
            index += 1


def _decode_query_component(value, label):
    _validate_percent_encoding(value, label)
    return unquote_to_bytes(value)


def _parse_query_string(query):
    pairs = []
    controls = {}
    control_counts = {}
    if not query:
        return pairs, controls
    for segment in query.split('&'):
        if not segment:
            _verification_error(
                'malformed_query',
                'The query string contains an empty component.',
            )
        raw_name, _, raw_value = segment.partition('=')
        name_bytes = _decode_query_component(
            raw_name, 'A query parameter name'
        )
        value_bytes = _decode_query_component(
            raw_value, 'A query parameter value'
        )
        try:
            decoded_name = name_bytes.decode('utf-8')
        except UnicodeDecodeError:
            decoded_name = None
        control_name = None
        if decoded_name is not None:
            lower_name = decoded_name.lower()
            canonical_name = _CONTROL_QUERY_PARAMETERS.get(lower_name)
            if canonical_name is not None:
                control_name = canonical_name
                control_counts[lower_name] = (
                    control_counts.get(lower_name, 0) + 1
                )
        pairs.append(
            (
                name_bytes,
                value_bytes,
                control_name,
                raw_name,
            )
        )
    for lower_name, count in control_counts.items():
        if count > 1:
            _verification_error(
                'duplicate_control_parameter',
                'Duplicate authentication query parameter: '
                f'{_CONTROL_QUERY_PARAMETERS[lower_name]}.',
            )
    for name_bytes, value_bytes, control_name, raw_name in pairs:
        if control_name is None:
            continue
        lower_name = control_name.lower()
        if raw_name != control_name:
            _verification_error(
                'invalid_control_parameter',
                'Authentication query parameters must use their '
                'exact names without case changes or escaping.',
            )
        try:
            control_value = value_bytes.decode('utf-8')
        except UnicodeDecodeError:
            _verification_error(
                'invalid_control_parameter',
                f'{control_name} must be valid UTF-8.',
            )
        if '\x00' in control_value:
            _verification_error(
                'invalid_control_parameter',
                f'{control_name} contains an invalid character.',
            )
        controls[lower_name] = control_value
    return pairs, controls


def _canonical_query_string(pairs):
    encoded_pairs = []
    for name_bytes, value_bytes, control_name, _ in pairs:
        if control_name == 'X-Amz-Signature':
            continue
        encoded_pairs.append(
            (
                quote_from_bytes(name_bytes, safe='-_.~'),
                quote_from_bytes(value_bytes, safe='-_.~'),
            )
        )
    encoded_pairs.sort()
    return '&'.join(f'{name}={value}' for name, value in encoded_pairs)


def _require_control(controls, name):
    key = name.lower()
    if key not in controls:
        _verification_error(
            'missing_control_parameter',
            f'Missing authentication query parameter: {name}.',
        )
    return controls[key]


def _normalize_headers(headers):
    grouped = {}
    if headers is None:
        return grouped
    if hasattr(headers, 'items'):
        items = headers.items()
    else:
        try:
            items = headers
        except TypeError:
            _verification_error(
                'invalid_headers',
                'Headers must be a mapping or an iterable of pairs.',
            )
    try:
        for name, value in items:
            if isinstance(name, bytes):
                name = name.decode('latin-1')
            if not isinstance(name, str) or not name:
                _verification_error(
                    'invalid_headers', 'A header name is invalid.'
                )
            if '\r' in name or '\n' in name:
                _verification_error(
                    'invalid_headers', 'A header name is invalid.'
                )
            values = value if isinstance(value, (list, tuple)) else [value]
            for header_value in values:
                if isinstance(header_value, bytes):
                    header_value = header_value.decode('latin-1')
                elif not isinstance(header_value, str):
                    header_value = str(header_value)
                if '\r' in header_value or '\n' in header_value:
                    _verification_error(
                        'invalid_headers',
                        'A header value contains a line break.',
                    )
                grouped.setdefault(name.lower(), []).append(header_value)
    except (TypeError, ValueError):
        _verification_error(
            'invalid_headers',
            'Headers must be a mapping or an iterable of pairs.',
        )
    return grouped


def _trim_header_value(value):
    return ' '.join(value.split())


def _parse_signed_headers(value, headers):
    if not value:
        _verification_error(
            'invalid_signed_headers',
            'X-Amz-SignedHeaders must not be empty.',
        )
    signed_headers = value.split(';')
    if any(not name for name in signed_headers):
        _verification_error(
            'invalid_signed_headers',
            'X-Amz-SignedHeaders contains an empty header name.',
        )
    for name in signed_headers:
        if name != name.lower() or any(
            character.isspace() for character in name
        ):
            _verification_error(
                'invalid_signed_headers',
                'Signed header names must be lowercase and unescaped.',
            )
    if len(signed_headers) != len(set(signed_headers)):
        _verification_error(
            'duplicate_signed_header',
            'X-Amz-SignedHeaders contains a duplicate header name.',
        )
    if signed_headers != sorted(signed_headers):
        _verification_error(
            'invalid_signed_headers',
            'Signed header names must be sorted.',
        )
    if 'host' not in signed_headers:
        _verification_error(
            'missing_host_header',
            'The Host header must be signed.',
        )
    missing = [name for name in signed_headers if name not in headers]
    if missing:
        _verification_error(
            'signed_header_not_received',
            'A header listed in X-Amz-SignedHeaders was not received: '
            f'{missing[0]}.',
        )
    return signed_headers


def _canonical_headers(signed_headers, headers):
    lines = []
    for name in signed_headers:
        value = ','.join(
            _trim_header_value(item) for item in headers[name]
        )
        lines.append(f'{name}:{value}')
    return '\n'.join(lines)


def _format_authority(hostname, port, scheme):
    if not hostname:
        return None
    host = hostname.lower()
    if ':' in host and not host.startswith('['):
        host = f'[{host}]'
    default_ports = {'http': 80, 'https': 443}
    if port is not None and port != default_ports.get((scheme or '').lower()):
        host = f'{host}:{port}'
    return host


def _parse_endpoint(endpoint):
    if not isinstance(endpoint, str) or not endpoint.strip():
        _verification_error(
            'invalid_endpoint', 'An expected endpoint is required.'
        )
    value = endpoint.strip()
    try:
        if '://' in value:
            parts = urlsplit(value)
        else:
            if value.startswith('//'):
                value = value[2:]
            parts = urlsplit(f'//{value}')
    except ValueError:
        _verification_error(
            'invalid_endpoint', 'The expected endpoint is not a valid URL.'
        )
    if parts.username is not None or parts.password is not None:
        _verification_error(
            'invalid_endpoint',
            'The expected endpoint must not contain user information.',
        )
    scheme = parts.scheme.lower() or None
    if scheme is not None and scheme not in ('http', 'https'):
        _verification_error(
            'invalid_endpoint',
            'The expected endpoint must use HTTP or HTTPS.',
        )
    try:
        authority = _format_authority(parts.hostname, parts.port, scheme)
    except ValueError:
        _verification_error(
            'invalid_endpoint', 'The expected endpoint has an invalid port.'
        )
    if authority is None:
        _verification_error(
            'invalid_endpoint', 'The expected endpoint has no host.'
        )
    return scheme, authority


def _parse_request_url(url):
    if not isinstance(url, str) or not url:
        _verification_error('invalid_url', 'A URL is required.')
    try:
        parts = urlsplit(url)
    except ValueError:
        _verification_error('invalid_url', 'The URL is not valid.')
    scheme = parts.scheme.lower()
    if scheme not in ('http', 'https'):
        _verification_error(
            'invalid_url', 'The URL must use HTTP or HTTPS.'
        )
    if parts.username is not None or parts.password is not None:
        _verification_error(
            'invalid_url', 'The URL must not contain user information.'
        )
    if parts.fragment:
        _verification_error(
            'invalid_url', 'The URL must not contain a fragment.'
        )
    try:
        authority = _format_authority(parts.hostname, parts.port, scheme)
    except ValueError:
        _verification_error('invalid_url', 'The URL has an invalid port.')
    if authority is None:
        _verification_error('invalid_url', 'The URL has no host.')
    path = parts.path
    if '\r' in path or '\n' in path or '\x00' in path:
        _verification_error(
            'invalid_url', 'The URL path contains an invalid character.'
        )
    _validate_percent_encoding(path, 'The URL path')
    return parts, scheme, authority, path


def _authority_from_host_header(value, scheme):
    if ',' in value:
        _verification_error(
            'host_mismatch', 'The Host header must contain one host.'
        )
    try:
        parts = urlsplit(f'//{value.strip()}')
        authority = _format_authority(parts.hostname, parts.port, scheme)
    except ValueError:
        _verification_error(
            'host_mismatch', 'The Host header is not valid.'
        )
    if (
        parts.username is not None
        or parts.password is not None
        or parts.path not in ('', '/')
        or parts.query
        or parts.fragment
        or authority is None
    ):
        _verification_error(
            'host_mismatch', 'The Host header is not valid.'
        )
    return authority


def _coerce_now(now):
    if now is None:
        return _Datetime.now(_UTC)
    if isinstance(now, (int, float)):
        return _Datetime.fromtimestamp(now, _UTC)
    if isinstance(now, _Datetime):
        if now.tzinfo is None:
            return now.replace(tzinfo=_UTC)
        return now.astimezone(_UTC)
    _verification_error(
        'invalid_current_time',
        'The current time must be a datetime or a POSIX timestamp.',
    )


def _parse_amz_date(value):
    if (
        len(value) != 16
        or value[8] != 'T'
        or value[-1] != 'Z'
        or not value[:8].isdigit()
        or not value[9:15].isdigit()
    ):
        _verification_error(
            'invalid_date',
            'X-Amz-Date must use the YYYYMMDDTHHMMSSZ format.',
        )
    try:
        return _Datetime.strptime(value, SIGV4_TIMESTAMP).replace(
            tzinfo=_UTC
        )
    except ValueError:
        _verification_error(
            'invalid_date', 'X-Amz-Date is not a valid timestamp.'
        )


def _parse_expires(value):
    if not value.isdigit():
        _verification_error(
            'invalid_expires',
            'X-Amz-Expires must be a positive integer.',
        )
    if len(value) > 10:
        _verification_error(
            'expires_too_long',
            'X-Amz-Expires exceeds the S3 maximum of seven days.',
        )
    try:
        expires = int(value)
    except ValueError:
        _verification_error(
            'invalid_expires',
            'X-Amz-Expires must be a positive integer.',
        )
    if expires <= 0:
        _verification_error(
            'invalid_expires',
            'X-Amz-Expires must be a positive integer.',
        )
    if expires > S3_PRESIGN_MAX_EXPIRES:
        _verification_error(
            'expires_too_long',
            'X-Amz-Expires exceeds the S3 maximum of seven days.',
        )
    return expires


def _parse_credential(value, expected_region, expected_service):
    parts = value.split('/')
    if len(parts) != 5 or parts[4] != 'aws4_request':
        _verification_error(
            'invalid_credential',
            'X-Amz-Credential does not contain a valid SigV4 scope.',
        )
    access_key, scope_date, region, service, _ = parts
    if not access_key or len(scope_date) != 8 or not scope_date.isdigit():
        _verification_error(
            'invalid_credential',
            'X-Amz-Credential does not contain a valid access key and date.',
        )
    if region != expected_region:
        _verification_error(
            'credential_region_mismatch',
            'The credential scope region does not match the expected region.',
        )
    if service != expected_service:
        _verification_error(
            'credential_service_mismatch',
            'The credential scope service does not match the expected '
            'service.',
        )
    return access_key, scope_date, region, service


def _to_text(value):
    if isinstance(value, bytes):
        try:
            return value.decode('utf-8')
        except UnicodeDecodeError:
            return None
    if isinstance(value, str):
        return value
    return None


def _mapping_value(mapping, names):
    for name in names:
        if name in mapping and mapping[name] is not None:
            return mapping[name]
    return None


def _extract_credentials(result):
    access_key = None
    secret_key = None
    token = None
    if isinstance(result, Mapping):
        access_key = _mapping_value(
            result, ('access_key', 'accessKeyId', 'AccessKeyId')
        )
        secret_key = _mapping_value(
            result,
            ('secret_key', 'secretKey', 'SecretAccessKey'),
        )
        token = _mapping_value(
            result,
            (
                'token',
                'session_token',
                'SessionToken',
                'aws_session_token',
            ),
        )
    elif isinstance(result, (tuple, list)):
        if len(result) == 2:
            secret_key, token = result
        elif len(result) == 3:
            access_key, secret_key, token = result
    else:
        access_key = getattr(result, 'access_key', None)
        secret_key = getattr(result, 'secret_key', None)
        token = getattr(result, 'token', None)
    access_key = _to_text(access_key) if access_key is not None else None
    secret_key = _to_text(secret_key) if secret_key is not None else None
    token = _to_text(token) if token is not None else None
    if not secret_key:
        _verification_error(
            'invalid_credentials',
            'The credential lookup did not return a secret key.',
        )
    if not token:
        token = None
    return access_key, secret_key, token


def _lookup_credentials(credentials_provider, access_key):
    if credentials_provider is None:
        _verification_error(
            'missing_credentials_provider',
            'A credential lookup callback is required.',
        )
    try:
        result = credentials_provider(access_key)
    except _PresignedUrlError:
        raise
    except Exception:
        _verification_error(
            'credential_lookup_failed', 'Credential lookup failed.'
        )
    if result is None:
        _verification_error(
            'unknown_access_key',
            'No credentials are available for the supplied access key.',
        )
    return _extract_credentials(result)


def _sign(key, message):
    return hmac.new(key, message.encode('utf-8'), sha256).digest()


def _calculate_signature(secret_key, scope, timestamp, canonical_request):
    string_to_sign = '\n'.join(
        [
            'AWS4-HMAC-SHA256',
            timestamp,
            scope,
            sha256(canonical_request.encode('utf-8')).hexdigest(),
        ]
    )
    date, region, service, terminator = scope.split('/')
    key = _sign((f'AWS4{secret_key}').encode('utf-8'), date)
    key = _sign(key, region)
    key = _sign(key, service)
    key = _sign(key, terminator)
    return hmac.new(
        key, string_to_sign.encode('utf-8'), sha256
    ).hexdigest()


def _resolve_alias(kwargs, value, *names):
    for name in names:
        if name in kwargs:
            value = kwargs.pop(name)
    return value


def verify_s3_presigned_url(
    url=None,
    method=None,
    headers=None,
    endpoint=None,
    region=None,
    service='s3',
    now=None,
    credentials_provider=None,
    **kwargs,
):
    """Verify an S3 AWS4-HMAC-SHA256 presigned query request offline.

    This verifies the request signature, credential scope, signed headers,
    Host, and validity window.  It does not verify the request body: S3
    presigned query signatures cover the body with ``UNSIGNED-PAYLOAD``, so
    a successful result says nothing about body integrity.

    :param url: The original URL exactly as received.
    :param method: The HTTP method as received.
    :param headers: Multivalue request headers as a mapping or pair iterable.
    :param endpoint: The fixed expected endpoint (origin or host).
    :param region: The fixed expected region.
    :param service: The fixed expected service.  Defaults to ``s3``.
    :param now: Injected current time as a datetime or POSIX timestamp.
    :param credentials_provider: Callable accepting an access key and
        returning credentials, or ``None`` for an unknown key.  Credentials
        may be a ``Credentials`` object, a mapping, or a tuple.
    :param max_clock_skew: Allowed future skew for X-Amz-Date, in seconds.
    :returns: :class:`PresignedUrlVerificationResult`
    """
    url = _resolve_alias(kwargs, url, 'original_url')
    method = _resolve_alias(kwargs, method, 'http_method')
    headers = _resolve_alias(kwargs, headers, 'request_headers')
    endpoint = _resolve_alias(
        kwargs, endpoint, 'expected_endpoint', 'fixed_endpoint'
    )
    region = _resolve_alias(
        kwargs, region, 'expected_region', 'fixed_region'
    )
    service = _resolve_alias(
        kwargs, service, 'expected_service', 'fixed_service'
    )
    now = _resolve_alias(kwargs, now, 'current_time', 'verification_time')
    credentials_provider = _resolve_alias(
        kwargs,
        credentials_provider,
        'credential_provider',
        'credential_callback',
        'credentials_callback',
        'credential_lookup',
        'credentials_lookup',
        'creds_lookup',
        'lookup_credentials',
        'get_credentials',
        'creds_provider',
    )
    max_clock_skew = _resolve_alias(
        kwargs,
        S3_PRESIGN_DEFAULT_CLOCK_SKEW,
        'max_clock_skew',
        'max_clock_skew_seconds',
        'allowed_clock_skew',
        'allowed_skew',
        'clock_skew',
        'clock_skew_seconds',
    )
    if kwargs:
        unexpected = next(iter(kwargs))
        raise TypeError(
            f"verify_s3_presigned_url() got an unexpected keyword "
            f"argument {unexpected!r}"
        )
    if method is None:
        method = 'GET'
    if not isinstance(method, str) or not method:
        return PresignedUrlVerificationResult(
            False, 'invalid_method', 'The HTTP method is required.'
        )
    method = method.upper()
    if any(character.isspace() for character in method):
        return PresignedUrlVerificationResult(
            False, 'invalid_method', 'The HTTP method is not valid.'
        )
    if not isinstance(max_clock_skew, (int, float)) or max_clock_skew < 0:
        return PresignedUrlVerificationResult(
            False,
            'invalid_clock_skew',
            'The allowed clock skew must be a non-negative number.',
        )
    if endpoint is None or region is None or service is None:
        return PresignedUrlVerificationResult(
            False,
            'invalid_expectation',
            'The expected endpoint, region, and service are required.',
        )
    if service != 's3':
        return PresignedUrlVerificationResult(
            False,
            'unsupported_service',
            'Only S3 presigned query signatures are supported.',
        )
    try:
        request_parts, scheme, request_authority, path = _parse_request_url(
            url
        )
        expected_scheme, expected_authority = _parse_endpoint(endpoint)
        if expected_scheme is not None and scheme != expected_scheme:
            _verification_error(
                'endpoint_mismatch',
                'The URL scheme does not match the expected endpoint.',
            )
        if request_authority != expected_authority:
            _verification_error(
                'endpoint_mismatch',
                'The URL host does not match the expected endpoint.',
            )
        normalized_headers = _normalize_headers(headers)
        if 'authorization' in normalized_headers:
            _verification_error(
                'authorization_header_not_allowed',
                'Authorization headers are not accepted by this '
                'query-signature verifier.',
            )
        pairs, controls = _parse_query_string(request_parts.query)
        algorithm = _require_control(controls, 'X-Amz-Algorithm')
        if algorithm != 'AWS4-HMAC-SHA256':
            _verification_error(
                'unsupported_algorithm',
                'Only AWS4-HMAC-SHA256 query signatures are supported.',
            )
        credential = _require_control(controls, 'X-Amz-Credential')
        timestamp = _require_control(controls, 'X-Amz-Date')
        expires_value = _require_control(controls, 'X-Amz-Expires')
        signed_headers_value = _require_control(
            controls, 'X-Amz-SignedHeaders'
        )
        provided_signature = _require_control(
            controls, 'X-Amz-Signature'
        )
        access_key, scope_date, _, _ = _parse_credential(
            credential, region, service
        )
        request_time = _parse_amz_date(timestamp)
        if scope_date != timestamp[:8]:
            _verification_error(
                'credential_date_mismatch',
                'The credential scope date does not match X-Amz-Date.',
            )
        expires = _parse_expires(expires_value)
        current_time = _coerce_now(now)
        if request_time > current_time + _Timedelta(
            seconds=max_clock_skew
        ):
            _verification_error(
                'clock_skew',
                'X-Amz-Date is too far in the future for the allowed '
                'clock skew.',
            )
        if current_time >= request_time + _Timedelta(seconds=expires):
            _verification_error(
                'expired', 'The presigned URL has expired.'
            )
        lookup_access_key, secret_key, token = _lookup_credentials(
            credentials_provider, access_key
        )
        if lookup_access_key is not None and lookup_access_key != access_key:
            _verification_error(
                'credential_mismatch',
                'The credential lookup returned a different access key.',
            )
        supplied_token = controls.get('x-amz-security-token')
        if token is not None:
            if supplied_token is None:
                _verification_error(
                    'missing_security_token',
                    'The credentials require X-Amz-Security-Token.',
                )
            if not hmac.compare_digest(
                token.encode('utf-8'), supplied_token.encode('utf-8')
            ):
                _verification_error(
                    'security_token_mismatch',
                    'X-Amz-Security-Token does not match the credentials.',
                )
        elif supplied_token is not None:
            _verification_error(
                'unexpected_security_token',
                'X-Amz-Security-Token was supplied for credentials without '
                'a session token.',
            )
        signed_headers = _parse_signed_headers(
            signed_headers_value, normalized_headers
        )
        host_values = normalized_headers.get('host', [])
        if len(host_values) != 1:
            _verification_error(
                'host_mismatch',
                'Exactly one Host header must be received.',
            )
        host_authority = _authority_from_host_header(
            host_values[0], scheme
        )
        if host_authority != expected_authority:
            _verification_error(
                'host_mismatch',
                'The Host header does not match the expected endpoint.',
            )
        payload_headers = normalized_headers.get(
            'x-amz-content-sha256', []
        )
        if payload_headers and any(
            value != UNSIGNED_PAYLOAD for value in payload_headers
        ):
            _verification_error(
                'unsupported_payload_mode',
                'Only S3 presigned UNSIGNED-PAYLOAD requests are '
                'supported.',
            )
        if not provided_signature or any(
            character not in _HEX_DIGITS
            for character in provided_signature
        ) or len(provided_signature) != 64:
            _verification_error(
                'malformed_signature',
                'X-Amz-Signature is not a valid SigV4 signature.',
            )
        canonical_query = _canonical_query_string(pairs)
        canonical_headers = _canonical_headers(
            signed_headers, normalized_headers
        )
        canonical_request = '\n'.join(
            [
                method,
                path,
                canonical_query,
                canonical_headers + '\n',
                ';'.join(signed_headers),
                UNSIGNED_PAYLOAD,
            ]
        )
        scope = '/'.join(
            [scope_date, region, service, 'aws4_request']
        )
        expected_signature = _calculate_signature(
            secret_key, scope, timestamp, canonical_request
        )
        if not hmac.compare_digest(
            expected_signature.encode('ascii'),
            provided_signature.encode('ascii'),
        ):
            _verification_error(
                'signature_mismatch',
                'The request signature does not match.',
            )
    except _PresignedUrlError as error:
        return PresignedUrlVerificationResult(
            False, error.reason, error.message
        )
    return PresignedUrlVerificationResult(
        True,
        'ok',
        'The presigned URL signature is valid. The request body is not '
        'covered because S3 presigned query signatures use '
        'UNSIGNED-PAYLOAD.',
    )


def verify_presigned_url(*args, **kwargs):
    """Alias for :func:`verify_s3_presigned_url`."""
    return verify_s3_presigned_url(*args, **kwargs)


def verify_s3_presigned_request(*args, **kwargs):
    """Alias for :func:`verify_s3_presigned_url`."""
    return verify_s3_presigned_url(*args, **kwargs)


validate_s3_presigned_url = verify_s3_presigned_url
validate_presigned_url = verify_s3_presigned_url
check_s3_presigned_url = verify_s3_presigned_url
verify_sigv4_presigned_url = verify_s3_presigned_url
verify_s3_sigv4_query_url = verify_s3_presigned_url
verify_presigned_request = verify_s3_presigned_url
validate_presigned_request = verify_s3_presigned_url


class S3PresignedUrlVerifier:
    """A reusable wrapper around :func:`verify_s3_presigned_url`."""

    def __init__(
        self,
        endpoint,
        region,
        service='s3',
        credentials_provider=None,
        now=None,
        max_clock_skew=S3_PRESIGN_DEFAULT_CLOCK_SKEW,
        **kwargs,
    ):
        endpoint = _resolve_alias(
            kwargs, endpoint, 'expected_endpoint', 'fixed_endpoint'
        )
        region = _resolve_alias(
            kwargs, region, 'expected_region', 'fixed_region'
        )
        service = _resolve_alias(
            kwargs, service, 'expected_service', 'fixed_service'
        )
        credentials_provider = _resolve_alias(
            kwargs,
            credentials_provider,
            'credential_provider',
            'credential_callback',
            'credentials_callback',
            'credential_lookup',
            'credentials_lookup',
            'creds_lookup',
            'lookup_credentials',
            'get_credentials',
            'creds_provider',
        )
        max_clock_skew = _resolve_alias(
            kwargs,
            max_clock_skew,
            'max_clock_skew_seconds',
            'allowed_clock_skew',
            'allowed_skew',
            'clock_skew',
            'clock_skew_seconds',
        )
        if kwargs:
            unexpected = next(iter(kwargs))
            raise TypeError(
                f"S3PresignedUrlVerifier() got an unexpected keyword "
                f"argument {unexpected!r}"
            )
        self._endpoint = endpoint
        self._region = region
        self._service = service
        self._credentials_provider = credentials_provider
        self._now = now
        self._max_clock_skew = max_clock_skew

    def verify(self, url, method='GET', headers=None, now=None):
        return verify_s3_presigned_url(
            url=url,
            method=method,
            headers=headers,
            endpoint=self._endpoint,
            region=self._region,
            service=self._service,
            now=self._now if now is None else now,
            credentials_provider=self._credentials_provider,
            max_clock_skew=self._max_clock_skew,
        )

    def validate(self, url, method='GET', headers=None, now=None):
        return self.verify(url, method, headers, now)

    def is_valid(self, url, method='GET', headers=None, now=None):
        return self.verify(url, method, headers, now).allowed


PresignedUrlVerifier = S3PresignedUrlVerifier
S3SigV4QueryVerifier = S3PresignedUrlVerifier
S3PresignedURLVerifier = S3PresignedUrlVerifier
S3PresignVerifier = S3PresignedUrlVerifier
SigV4PresignedUrlVerifier = S3PresignedUrlVerifier


class S3SigV4PostAuth(SigV4Auth):
    """
    Presigns a s3 post

    Implementation doc here:
    http://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-UsingHTTPPOST.html
    """

    def add_auth(self, request):
        datetime_now = get_current_datetime()
        request.context['timestamp'] = datetime_now.strftime(SIGV4_TIMESTAMP)

        fields = {}
        if request.context.get('s3-presign-post-fields', None) is not None:
            fields = request.context['s3-presign-post-fields']

        policy = {}
        conditions = []
        if request.context.get('s3-presign-post-policy', None) is not None:
            policy = request.context['s3-presign-post-policy']
            if policy.get('conditions', None) is not None:
                conditions = policy['conditions']

        policy['conditions'] = conditions

        fields['x-amz-algorithm'] = 'AWS4-HMAC-SHA256'
        fields['x-amz-credential'] = self.scope(request)
        fields['x-amz-date'] = request.context['timestamp']

        conditions.append({'x-amz-algorithm': 'AWS4-HMAC-SHA256'})
        conditions.append({'x-amz-credential': self.scope(request)})
        conditions.append({'x-amz-date': request.context['timestamp']})

        if self.credentials.token is not None:
            fields['x-amz-security-token'] = self.credentials.token
            conditions.append({'x-amz-security-token': self.credentials.token})

        # Dump the base64 encoded policy into the fields dictionary.
        fields['policy'] = base64.b64encode(
            json.dumps(policy).encode('utf-8')
        ).decode('utf-8')

        fields['x-amz-signature'] = self.signature(fields['policy'], request)

        request.context['s3-presign-post-fields'] = fields
        request.context['s3-presign-post-policy'] = policy


class HmacV1Auth(BaseSigner):
    # List of Query String Arguments of Interest
    QSAOfInterest = [
        'accelerate',
        'acl',
        'cors',
        'defaultObjectAcl',
        'location',
        'logging',
        'partNumber',
        'policy',
        'requestPayment',
        'torrent',
        'versioning',
        'versionId',
        'versions',
        'website',
        'uploads',
        'uploadId',
        'response-content-type',
        'response-content-language',
        'response-expires',
        'response-cache-control',
        'response-content-disposition',
        'response-content-encoding',
        'delete',
        'lifecycle',
        'tagging',
        'restore',
        'storageClass',
        'notification',
        'replication',
        'requestPayment',
        'analytics',
        'metrics',
        'inventory',
        'select',
        'select-type',
        'object-lock',
    ]

    def __init__(self, credentials, service_name=None, region_name=None):
        self.credentials = credentials

    def sign_string(self, string_to_sign):
        new_hmac = hmac.new(
            self.credentials.secret_key.encode('utf-8'), digestmod=sha1
        )
        new_hmac.update(string_to_sign.encode('utf-8'))
        return encodebytes(new_hmac.digest()).strip().decode('utf-8')

    def canonical_standard_headers(self, headers):
        interesting_headers = ['content-md5', 'content-type', 'date']
        hoi = []
        if 'Date' in headers:
            del headers['Date']
        headers['Date'] = self._get_date()
        for ih in interesting_headers:
            found = False
            for key in headers:
                lk = key.lower()
                if headers[key] is not None and lk == ih:
                    hoi.append(headers[key].strip())
                    found = True
            if not found:
                hoi.append('')
        return '\n'.join(hoi)

    def canonical_custom_headers(self, headers):
        hoi = []
        custom_headers = {}
        for key in headers:
            lk = key.lower()
            if headers[key] is not None:
                if lk.startswith('x-amz-'):
                    custom_headers[lk] = ','.join(
                        v.strip() for v in headers.get_all(key)
                    )
        sorted_header_keys = sorted(custom_headers.keys())
        for key in sorted_header_keys:
            hoi.append(f"{key}:{custom_headers[key]}")
        return '\n'.join(hoi)

    def unquote_v(self, nv):
        """
        TODO: Do we need this?
        """
        if len(nv) == 1:
            return nv
        else:
            return (nv[0], unquote(nv[1]))

    def canonical_resource(self, split, auth_path=None):
        # don't include anything after the first ? in the resource...
        # unless it is one of the QSA of interest, defined above
        # NOTE:
        # The path in the canonical resource should always be the
        # full path including the bucket name, even for virtual-hosting
        # style addressing.  The ``auth_path`` keeps track of the full
        # path for the canonical resource and would be passed in if
        # the client was using virtual-hosting style.
        if auth_path is not None:
            buf = auth_path
        else:
            buf = split.path
        if split.query:
            qsa = split.query.split('&')
            qsa = [a.split('=', 1) for a in qsa]
            qsa = [
                self.unquote_v(a) for a in qsa if a[0] in self.QSAOfInterest
            ]
            if len(qsa) > 0:
                qsa.sort(key=itemgetter(0))
                qsa = ['='.join(a) for a in qsa]
                buf += '?'
                buf += '&'.join(qsa)
        return buf

    def canonical_string(
        self, method, split, headers, expires=None, auth_path=None
    ):
        cs = method.upper() + '\n'
        cs += self.canonical_standard_headers(headers) + '\n'
        custom_headers = self.canonical_custom_headers(headers)
        if custom_headers:
            cs += custom_headers + '\n'
        cs += self.canonical_resource(split, auth_path=auth_path)
        return cs

    def get_signature(
        self, method, split, headers, expires=None, auth_path=None
    ):
        if self.credentials.token:
            del headers['x-amz-security-token']
            headers['x-amz-security-token'] = self.credentials.token
        string_to_sign = self.canonical_string(
            method, split, headers, auth_path=auth_path
        )
        logger.debug('StringToSign:\n%s', string_to_sign)
        return self.sign_string(string_to_sign)

    def add_auth(self, request):
        if self.credentials is None:
            raise NoCredentialsError
        logger.debug("Calculating signature using hmacv1 auth.")
        split = urlsplit(request.url)
        logger.debug("HTTP request method: %s", request.method)
        signature = self.get_signature(
            request.method, split, request.headers, auth_path=request.auth_path
        )
        self._inject_signature(request, signature)

    def _get_date(self):
        return formatdate(usegmt=True)

    def _inject_signature(self, request, signature):
        if 'Authorization' in request.headers:
            # We have to do this because request.headers is not
            # normal dictionary.  It has the (unintuitive) behavior
            # of aggregating repeated setattr calls for the same
            # key value.  For example:
            # headers['foo'] = 'a'; headers['foo'] = 'b'
            # list(headers) will print ['foo', 'foo'].
            del request.headers['Authorization']

        auth_header = f"AWS {self.credentials.access_key}:{signature}"
        request.headers['Authorization'] = auth_header


class HmacV1QueryAuth(HmacV1Auth):
    """
    Generates a presigned request for s3.

    Spec from this document:

    http://docs.aws.amazon.com/AmazonS3/latest/dev/RESTAuthentication.html
    #RESTAuthenticationQueryStringAuth

    """

    DEFAULT_EXPIRES = 3600

    def __init__(self, credentials, expires=DEFAULT_EXPIRES):
        self.credentials = credentials
        self._expires = expires

    def _get_date(self):
        return str(int(time.time() + int(self._expires)))

    def _inject_signature(self, request, signature):
        query_dict = {}
        query_dict['AWSAccessKeyId'] = self.credentials.access_key
        query_dict['Signature'] = signature

        for header_key in request.headers:
            lk = header_key.lower()
            # For query string requests, Expires is used instead of the
            # Date header.
            if header_key == 'Date':
                query_dict['Expires'] = request.headers['Date']
            # We only want to include relevant headers in the query string.
            # These can be anything that starts with x-amz, is Content-MD5,
            # or is Content-Type.
            elif lk.startswith('x-amz-') or lk in (
                'content-md5',
                'content-type',
            ):
                query_dict[lk] = request.headers[lk]
        # Combine all of the identified headers into an encoded
        # query string
        new_query_string = percent_encode_sequence(query_dict)

        # Create a new url with the presigned url.
        p = urlsplit(request.url)
        if p[3]:
            # If there was a pre-existing query string, we should
            # add that back before injecting the new query string.
            new_query_string = f'{p[3]}&{new_query_string}'
        new_url_parts = (p[0], p[1], p[2], new_query_string, p[4])
        request.url = urlunsplit(new_url_parts)


class HmacV1PostAuth(HmacV1Auth):
    """
    Generates a presigned post for s3.

    Spec from this document:

    http://docs.aws.amazon.com/AmazonS3/latest/dev/UsingHTTPPOST.html
    """

    def add_auth(self, request):
        fields = {}
        if request.context.get('s3-presign-post-fields', None) is not None:
            fields = request.context['s3-presign-post-fields']

        policy = {}
        conditions = []
        if request.context.get('s3-presign-post-policy', None) is not None:
            policy = request.context['s3-presign-post-policy']
            if policy.get('conditions', None) is not None:
                conditions = policy['conditions']

        policy['conditions'] = conditions

        fields['AWSAccessKeyId'] = self.credentials.access_key

        if self.credentials.token is not None:
            fields['x-amz-security-token'] = self.credentials.token
            conditions.append({'x-amz-security-token': self.credentials.token})

        # Dump the base64 encoded policy into the fields dictionary.
        fields['policy'] = base64.b64encode(
            json.dumps(policy).encode('utf-8')
        ).decode('utf-8')

        fields['signature'] = self.sign_string(fields['policy'])

        request.context['s3-presign-post-fields'] = fields
        request.context['s3-presign-post-policy'] = policy


class BearerAuth(TokenSigner):
    """
    Performs bearer token authorization by placing the bearer token in the
    Authorization header as specified by Section 2.1 of RFC 6750.

    https://datatracker.ietf.org/doc/html/rfc6750#section-2.1
    """

    def add_auth(self, request):
        if self.auth_token is None:
            raise NoAuthTokenError()

        # Bearer tokens are sent in plaintext so must only be sent over TLS
        if not request.url.startswith('https'):
            raise InvalidEndpointConfigurationError(
                msg='Bearer authorization requires an HTTPS endpoint.'
            )

        auth_header = f'Bearer {self.auth_token.token}'
        if 'Authorization' in request.headers:
            del request.headers['Authorization']
        request.headers['Authorization'] = auth_header


def resolve_auth_type(auth_trait):
    for auth_type in auth_trait:
        if auth_type == 'smithy.api#noAuth':
            return AUTH_TYPE_TO_SIGNATURE_VERSION[auth_type]
        elif auth_type in AUTH_TYPE_TO_SIGNATURE_VERSION:
            signature_version = AUTH_TYPE_TO_SIGNATURE_VERSION[auth_type]
            if signature_version in AUTH_TYPE_MAPS:
                return signature_version
        else:
            raise UnknownSignatureVersionError(signature_version=auth_type)
    raise UnsupportedSignatureVersionError(signature_version=auth_trait)


def resolve_auth_scheme_preference(preference_list, auth_options):
    service_supported = [scheme.split('#')[-1] for scheme in auth_options]

    unsupported = [
        scheme
        for scheme in preference_list
        if scheme not in AUTH_PREF_TO_SIGNATURE_VERSION
    ]
    if unsupported:
        logger.debug(
            "Unsupported auth schemes in preference list: %r", unsupported
        )

    combined = preference_list + service_supported
    prioritized_schemes = [
        scheme
        for scheme in dict.fromkeys(combined)
        if scheme in service_supported
    ]

    for scheme in prioritized_schemes:
        if scheme == 'noAuth':
            return AUTH_PREF_TO_SIGNATURE_VERSION[scheme]
        sig_version = AUTH_PREF_TO_SIGNATURE_VERSION.get(scheme)
        if sig_version in AUTH_TYPE_MAPS:
            return sig_version

    raise UnsupportedSignatureVersionError(
        signature_version=', '.join(sorted(service_supported))
    )


AUTH_TYPE_MAPS = {
    'v2': SigV2Auth,
    'v3': SigV3Auth,
    'v3https': SigV3Auth,
    's3': HmacV1Auth,
    's3-query': HmacV1QueryAuth,
    's3-presign-post': HmacV1PostAuth,
    's3v4-presign-post': S3SigV4PostAuth,
    'v4-s3express': S3ExpressAuth,
    'v4-s3express-query': S3ExpressQueryAuth,
    'v4-s3express-presign-post': S3ExpressPostAuth,
    'bearer': BearerAuth,
}

# Define v4 signers depending on if CRT is present
if HAS_CRT:
    from botocore.crt.auth import CRT_AUTH_TYPE_MAPS

    AUTH_TYPE_MAPS.update(CRT_AUTH_TYPE_MAPS)
else:
    AUTH_TYPE_MAPS.update(
        {
            'v4': SigV4Auth,
            'v4-query': SigV4QueryAuth,
            's3v4': S3SigV4Auth,
            's3v4-query': S3SigV4QueryAuth,
        }
    )

AUTH_TYPE_TO_SIGNATURE_VERSION = {
    'aws.auth#sigv4': 'v4',
    'aws.auth#sigv4a': 'v4a',
    'smithy.api#httpBearerAuth': 'bearer',
    'smithy.api#noAuth': 'none',
}

# Mapping used specifically for resolving user-configured auth scheme preferences.
# This is similar to AUTH_TYPE_TO_SIGNATURE_VERSION, but uses simplified keys by
# stripping the auth trait prefixes ('smithy.api#httpBearerAuth' → 'httpBearerAuth').
# These simplified keys match what customers are expected to provide in configuration.
AUTH_PREF_TO_SIGNATURE_VERSION = {
    auth_scheme.split('#')[-1]: sig_version
    for auth_scheme, sig_version in AUTH_TYPE_TO_SIGNATURE_VERSION.items()
}
