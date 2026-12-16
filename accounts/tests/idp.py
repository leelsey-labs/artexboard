# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""An in-process OpenID provider for tests, with an RSA key made at start-up (no key is stored anywhere)."""

import base64
import hashlib
import json
import math
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from accounts.oidc import SHA256_PREFIX

SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p ** 0.5) + 1, 2))]
CLIENT_ID, CLIENT_SECRET = 'artexboard', 'test-client-secret'


def _probable_prime(n, rounds=24):
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        n = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if all(n % p for p in SMALL_PRIMES) and _probable_prime(n):
            return n


def rsa_key(bits=2048):
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            return p * q, e, pow(e, -1, phi)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def sign(key, data):
    n, _, d = key
    size = (n.bit_length() + 7) // 8
    digest = hashlib.sha256(data).digest()
    em = b'\x00\x01' + b'\xff' * (size - 3 - len(SHA256_PREFIX) - len(digest)) + b'\x00' + SHA256_PREFIX + digest
    return pow(int.from_bytes(em), d, n).to_bytes(size)


class FakeIdP:
    KEY = None  # made once per test run

    def __init__(self):
        if FakeIdP.KEY is None:
            FakeIdP.KEY = rsa_key()
        self.key = FakeIdP.KEY
        self.kid = 'test-key'
        self.codes = {}
        self.token_requests = []

    def start(self):
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, doc):
                body = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == '/.well-known/openid-configuration':
                    self.reply(200, idp.discovery())
                elif self.path == '/jwks':
                    n, e, _ = idp.key
                    self.reply(200, {'keys': [{'kty': 'RSA', 'kid': idp.kid, 'use': 'sig', 'alg': 'RS256',
                                               'n': b64(n.to_bytes((n.bit_length() + 7) // 8)),
                                               'e': b64(e.to_bytes(3))}]})
                else:
                    self.reply(404, {'error': 'not_found'})

            def do_POST(self):
                form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers['Content-Length'])).decode()))
                idp.token_requests.append({'form': form, 'auth': self.headers.get('Authorization', '')})
                expected = 'Basic ' + base64.b64encode(f'{CLIENT_ID}:{CLIENT_SECRET}'.encode()).decode()
                grant = idp.codes.pop(form.get('code'), None)
                if self.headers.get('Authorization') != expected:
                    self.reply(401, {'error': 'invalid_client'})
                elif grant is None or form.get('redirect_uri') != grant['redirect_uri'] or b64(
                        hashlib.sha256(form.get('code_verifier', '').encode()).digest()) != grant['challenge']:
                    self.reply(400, {'error': 'invalid_grant'})
                else:
                    self.reply(200, {'id_token': grant['id_token'], 'token_type': 'Bearer', 'access_token': 'x'})

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.issuer = f'http://127.0.0.1:{self.server.server_address[1]}'
        threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def discovery(self):
        return {'issuer': self.issuer, 'authorization_endpoint': f'{self.issuer}/authorize',
                'token_endpoint': f'{self.issuer}/token', 'jwks_uri': f'{self.issuer}/jwks'}

    def claims(self, nonce, **extra):
        now = int(time.time())
        return {'iss': self.issuer, 'aud': CLIENT_ID, 'sub': 'user-123', 'iat': now, 'exp': now + 300,
                'nonce': nonce, 'email': 'op@example.test', 'email_verified': True, **extra}

    def token(self, claims, header=None, key=None):
        head = b64(json.dumps(header or {'alg': 'RS256', 'kid': self.kid, 'typ': 'JWT'}).encode())
        body = b64(json.dumps(claims).encode())
        return f'{head}.{body}.{b64(sign(key or self.key, f"{head}.{body}".encode()))}'

    def issue(self, code, auth_url, id_token):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(auth_url).query))
        self.codes[code] = {'redirect_uri': q['redirect_uri'], 'challenge': q['code_challenge'], 'id_token': id_token}
        return q
