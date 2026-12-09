"""F-04: hard-coded fallback SECRET_KEY allows session forgery."""
import os, subprocess, sys
from flask import Flask
from flask.sessions import SecureCookieSessionInterface
from conftest import OLD_SECRET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_key_is_not_the_hardcoded_fallback_when_env_is_unset():
    env = {k: v for k, v in os.environ.items() if k != "SECRET_KEY"}
    out = subprocess.run([sys.executable, "-c", "import app; print(app.app.config['SECRET_KEY'])"],
                         cwd=ROOT, env=env, capture_output=True, text=True, check=True).stdout.strip()
    assert out and out != OLD_SECRET


def test_cookie_forged_with_old_key_is_rejected(client):
    forger = Flask("forger")
    forger.secret_key = OLD_SECRET
    forged = SecureCookieSessionInterface().get_signing_serializer(forger).dumps({"user_id": 1})
    client.set_cookie("session", forged)
    assert client.get("/api/me").status_code == 302  # not authenticated


def test_key_from_environment_is_used():
    env = dict(os.environ, SECRET_KEY="from-env-123")
    out = subprocess.run([sys.executable, "-c", "import app; print(app.app.config['SECRET_KEY'])"],
                         cwd=ROOT, env=env, capture_output=True, text=True, check=True).stdout.strip()
    assert out == "from-env-123"
