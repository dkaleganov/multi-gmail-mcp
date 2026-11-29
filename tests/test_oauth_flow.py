"""The sign-in flow's library contract (characterization; guards oauthlib upgrades): a synthetic
Desktop client builds an InstalledAppFlow, the authorization URL carries state and an S256 PKCE
challenge, and fetch_token sends the code, the verifier and the redirect URI to the client's token
endpoint and parses the response. The HTTP layer is a stub and every socket connect is refused."""
from tests import support  # noqa: F401  (must be first: isolates the runtime root)

import json
import socket
import unittest
import urllib.parse
from unittest import mock

TOKEN_URI = "https://oauth2.example.test/token"
AUTH_URI = "https://accounts.example.test/o/oauth2/auth"
CLIENT = {"installed": {
    "client_id": "synthetic-client.apps.example.test", "client_secret": "synthetic-secret",
    "auth_uri": AUTH_URI, "token_uri": TOKEN_URI, "redirect_uris": ["http://localhost"],
}}
SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]
REDIRECT = "http://localhost:8765/"


def _no_socket(*a, **k):
    raise AssertionError("a socket connect was attempted")


class _StubAdapter:
    """A requests transport adapter that records the request and returns a canned token."""

    def __init__(self):
        self.requests = []

    def send(self, request, **kwargs):
        import requests

        self.requests.append(request)
        resp = requests.Response()
        resp.status_code = 200
        resp.headers["Content-Type"] = "application/json"
        resp._content = json.dumps({"access_token": "synthetic-access", "token_type": "Bearer",
                                    "expires_in": 3600, "refresh_token": "synthetic-refresh",
                                    "scope": " ".join(SCOPES)}).encode()
        resp.url = request.url
        resp.request = request
        return resp

    def close(self):
        pass


class OAuthFlowTests(unittest.TestCase):
    def setUp(self):
        patches = [mock.patch.object(socket.socket, "connect", _no_socket),
                   mock.patch.object(socket.socket, "connect_ex", _no_socket),
                   mock.patch.object(socket, "create_connection", _no_socket)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        from google_auth_oauthlib.flow import InstalledAppFlow

        self.flow = InstalledAppFlow.from_client_config(CLIENT, SCOPES)
        self.flow.redirect_uri = REDIRECT

    def test_flow_from_synthetic_desktop_client(self):
        self.assertEqual(self.flow.client_type, "installed")
        self.assertEqual(self.flow.client_config["token_uri"], TOKEN_URI)

    def test_authorization_url_carries_state_and_pkce(self):
        url, state = self.flow.authorization_url(prompt="consent")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertTrue(url.startswith(AUTH_URI + "?"))
        self.assertEqual(q["state"], [state])
        self.assertTrue(q["code_challenge"][0])
        self.assertEqual(q["code_challenge_method"], ["S256"])
        self.assertEqual(q["redirect_uri"], [REDIRECT])
        self.assertEqual(q["response_type"], ["code"])

    def test_fetch_token_posts_code_verifier_and_redirect(self):
        self.flow.authorization_url(prompt="consent")
        stub = _StubAdapter()
        self.flow.oauth2session.mount("https://", stub)
        token = self.flow.fetch_token(code="synthetic-code")
        self.assertEqual(len(stub.requests), 1)
        req = stub.requests[0]
        self.assertEqual(req.method, "POST")
        self.assertEqual(req.url, TOKEN_URI)
        body = urllib.parse.parse_qs(req.body if isinstance(req.body, str) else req.body.decode())
        self.assertEqual(body["grant_type"], ["authorization_code"])
        self.assertEqual(body["code"], ["synthetic-code"])
        self.assertEqual(body["code_verifier"], [self.flow.code_verifier])
        self.assertEqual(body["redirect_uri"], [REDIRECT])
        self.assertEqual(token["access_token"], "synthetic-access")
        creds = self.flow.credentials
        self.assertEqual(creds.token, "synthetic-access")
        self.assertEqual(creds.refresh_token, "synthetic-refresh")

    def test_isolated(self):
        support.assert_isolated(self)


if __name__ == "__main__":
    unittest.main()
