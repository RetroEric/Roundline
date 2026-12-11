import hashlib
import html
import json
import os
import secrets
import tempfile
from getpass import getpass
from pathlib import Path


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024 * 1024)


def configure(path: Path):
    username = input("Roundline username: ").strip()
    password = getpass("Roundline password: ")
    confirmation = getpass("Repeat password: ")
    if not username or len(username) > 64 or not 12 <= len(password) <= 256 or password != confirmation:
        raise SystemExit("Choose a username and matching passwords of 12–256 characters.")
    salt = secrets.token_bytes(16)
    record = {"username": username, "salt": salt.hex(), "hash": password_hash(password, salt).hex()}
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(record, file)
            file.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def login_page(message=""):
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Roundline sign in</title>
<style>
:root {{ color-scheme: dark; background: #0d1116; color: #edf1f6; font: 16px system-ui; }}
main {{ max-width: 24rem; margin: 12vh auto; padding: 1.5rem; }}
label, input {{ display: block; }} input {{ width: 100%; box-sizing: border-box; margin: .4rem 0 1rem; padding: .6rem; }}
button {{ padding: .6rem 1rem; }}
</style><main><h1>Sign in to Roundline</h1><p role="status">{html.escape(message)}</p>
<form action="/login" method="post">
<label>Username<input name="username" autocomplete="username" maxlength="64" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" maxlength="256" required></label>
<button type="submit">Sign in</button></form></main></html>"""
