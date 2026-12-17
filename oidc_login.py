"""OpenBao OIDC public client. No passwords or browser tokens cross the gateway."""
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import ssl
from urllib.parse import urlencode, urlsplit

import jwt

CALLBACK = "/api/oidc/callback"


def check(condition):
    if not condition:
        raise ValueError("OIDC verification failed")


def b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def half(value):
    return b64(hashlib.sha256(value.encode("ascii")).digest()[:16])


class Login:
    def __init__(self, config, origin):
        self.origin, self.redirect = origin, origin + CALLBACK
        self.base, self.client, self.subject = config["url"], config["client_id"], config["subject"]
        self.provider = config["provider"]
        check(re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", self.base))
        check(re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", self.provider))
        check(re.fullmatch(r"[a-zA-Z0-9_-]{10,256}", self.client))
        check(re.fullmatch(r"[a-f0-9-]{36}", self.subject))
        self.path = "/v1/identity/oidc/provider/" + self.provider
        self.issuer = self.base + self.path
        # Only use an explicitly configured back channel. No endpoint discovery from user input.
        backend = config.get("backchannel", self.base)
        check(backend == self.base or
              (backend == "http://openbao:8200" and backend == os.getenv("BAO_ADDR")))
        self.url = urlsplit(backend)
        self.binding = hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()

    def start(self, state, verifier, nonce):
        query = urlencode(dict(response_type="code", client_id=self.client, redirect_uri=self.redirect,
                               scope="openid", state=state, nonce=nonce, code_challenge_method="S256",
                               code_challenge=b64(hashlib.sha256(verifier.encode("ascii")).digest())))
        return self.base + "/ui/vault/identity/oidc/provider/" + self.provider + "/authorize?" + query

    def request(self, path, fields=None):
        if self.url.scheme == "https":
            c = http.client.HTTPSConnection(self.url.hostname, self.url.port, timeout=8,
                                            context=ssl.create_default_context())
        else:
            c = http.client.HTTPConnection(self.url.hostname, self.url.port, timeout=8)
        try:
            if fields is None:
                c.request("GET", self.path + path)
            else:
                c.request("POST", self.path + path, urlencode(fields),
                          {"Content-Type": "application/x-www-form-urlencoded"})
            response = c.getresponse()
            check(response.status == 200)
            raw = response.read(131073)
            check(len(raw) <= 131072)
            return json.loads(raw)
        finally:
            c.close()

    def finish(self, code, verifier, nonce):
        check(code.isascii() and 1 <= len(code) <= 1024)
        result = self.request("/token", dict(grant_type="authorization_code", redirect_uri=self.redirect,
                              code=code, client_id=self.client, code_verifier=verifier))
        token = result["id_token"]
        header = jwt.get_unverified_header(token)
        check(header["alg"] == "RS256" and isinstance(header["kid"], str) and not header.get("crit"))
        keys = self.request("/.well-known/keys")["keys"]
        key, = [k for k in keys if k.get("kid") == header["kid"] and k["kty"] == "RSA"
                and k.get("use", "sig") == "sig" and k.get("alg", "RS256") == "RS256"]
        public = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(key))
        check(public.key_size >= 2048)
        claims = jwt.decode(token, public, algorithms=["RS256"], audience=self.client, issuer=self.issuer,
                            leeway=5, options={"strict_aud": True,
                            "require": ["iat", "exp", "iss", "sub", "aud", "nonce"]})
        check(claims["sub"] == self.subject and claims.get("azp", self.client) == self.client)
        check(hmac.compare_digest(nonce, claims["nonce"]) and 0 < claims["exp"] - claims["iat"] <= 300)
        for name, value in (("c_hash", code), ("at_hash", result["access_token"])):
            if name in claims:
                check(hmac.compare_digest(half(value), claims[name]))
        # The short OpenBao access token is never persisted or used for management.
