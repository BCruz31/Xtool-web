"""Owner-only GitHub OAuth with expiring server-side sessions."""
import os
import secrets
import time
import threading
import json
import urllib.request
import urllib.parse

OWNER_ID = 85949411
ORIGIN = "https://xtool-signing.onrender.com"
CALLBACK = ORIGIN + "/auth/github/callback"

class Sessions:
    def __init__(self):
        self.lock = threading.Lock()
        self.states = {}
        self.sessions = {}

    def issue(self, store, ttl):
        with self.lock:
            now = time.monotonic()
            for key in list(store):
                if store[key] <= now:
                    del store[key]
            if len(store) >= 256:
                raise RuntimeError("Session capacity reached")
            key = secrets.token_urlsafe(32)
            store[key] = now + ttl
            return key

    def begin(self):
        return self.issue(self.states, 600)

    def consume(self, state):
        with self.lock:
            return self.states.pop(state, 0) > time.monotonic()

    def login(self, profile):
        if type(profile.get("id")) is not int or profile["id"] != OWNER_ID:
            raise PermissionError("Owner access required")
        return self.issue(self.sessions, 28800)

    def valid(self, key):
        with self.lock:
            return self.sessions.get(key, 0) > time.monotonic()

    def logout(self, key):
        with self.lock:
            self.sessions.pop(key, None)

def authorization_url(state):
    return "https://github.com/login/oauth/authorize?" + urllib.parse.urlencode({
        "client_id": os.environ["GITHUB_CLIENT_ID"],
        "redirect_uri": CALLBACK, "state": state})

def github_profile(code):
    data = urllib.parse.urlencode({
        "client_id": os.environ["GITHUB_CLIENT_ID"],
        "client_secret": os.environ["GITHUB_CLIENT_SECRET"],
        "code": code, "redirect_uri": CALLBACK}).encode()
    req = urllib.request.Request("https://github.com/login/oauth/access_token",
        data=data, headers={"Accept":"application/json"})
    with urllib.request.urlopen(req, timeout=15) as response:
        token = json.load(response)["access_token"]
    req = urllib.request.Request("https://api.github.com/user",
        headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
                 "User-Agent":"XTool-Web"})
    with urllib.request.urlopen(req, timeout=15) as response:
        return json.load(response)
