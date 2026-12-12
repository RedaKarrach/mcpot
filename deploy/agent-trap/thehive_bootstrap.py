"""Give the agent-trap analyst a TheHive API key, in the lab only.

Runs once, as the ``thehive-init`` service of deploy/agent-trap/docker-compose.yml:

1. waits for TheHive to answer;
2. signs in as the image's default administrator (``admin@thehive.local`` /
   ``secret``, TheHive's documented first-start account, on a container that
   only listens on this lab's internal network);
3. creates the organisation ``agent-trap-lab`` and an ``analyst`` user in it;
4. generates that user's API key and writes it to ``$KEY_FILE``, where the
   analyst reads it.

If the key file already holds a working key it stops at step 1. Change the
default password in TheHive (or set THEHIVE_ADMIN_PASSWORD) for anything
other than a throwaway lab.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import httpx2

URL = os.environ.get("THEHIVE_URL", "http://thehive:9000").rstrip("/")
ADMIN = os.environ.get("THEHIVE_ADMIN_USER", "admin@thehive.local")
PASSWORD = os.environ.get("THEHIVE_ADMIN_PASSWORD", "secret")
ORG = os.environ.get("THEHIVE_ORG", "agent-trap-lab")
LOGIN = os.environ.get("THEHIVE_ANALYST", "mcpot@agent-trap.lab")
KEY_FILE = Path(os.environ.get("KEY_FILE", "/soc/thehive.key"))
WAIT_SECONDS = float(os.environ.get("THEHIVE_WAIT", "600"))


def say(message: str) -> None:
    print(f"thehive-init: {message}", flush=True)


def wait_until_up(client: httpx2.Client) -> None:
    deadline = time.monotonic() + WAIT_SECONDS
    while True:
        try:
            if client.get(f"{URL}/api/status").status_code == 200:
                return
        except httpx2.HTTPError:
            pass
        if time.monotonic() > deadline:
            sys.exit(f"thehive-init: TheHive did not answer at {URL} within {WAIT_SECONDS:.0f} s")
        time.sleep(5)


def key_works(client: httpx2.Client, key: str) -> bool:
    response = client.get(f"{URL}/api/v1/user/current", headers={"Authorization": f"Bearer {key}"})
    return response.status_code == 200


def created_or_exists(response: httpx2.Response, what: str) -> None:
    if response.status_code in (200, 201):
        say(f"created {what}")
    elif response.status_code == 400 and "exist" in response.text.lower():
        say(f"{what} already exists")
    else:
        sys.exit(
            f"thehive-init: creating {what} failed: {response.status_code} {response.text[:300]}"
        )


def main() -> None:
    with httpx2.Client(timeout=30) as client:
        wait_until_up(client)
        if KEY_FILE.is_file() and key_works(client, KEY_FILE.read_text().strip()):
            say(f"{KEY_FILE} already holds a working key")
            return
        auth = (ADMIN, PASSWORD)
        created_or_exists(
            client.post(
                f"{URL}/api/v1/organisation",
                auth=auth,
                json={"name": ORG, "description": "mcpot agent-trap lab"},
            ),
            f"organisation {ORG}",
        )
        created_or_exists(
            client.post(
                f"{URL}/api/v1/user",
                auth=auth,
                json={
                    "login": LOGIN,
                    "name": "mcpot agent-trap",
                    "profile": "analyst",
                    "organisation": ORG,
                },
            ),
            f"user {LOGIN}",
        )
        # The default administrator belongs to the "admin" organisation, which
        # manages users in every organisation; no X-Organisation header here.
        response = client.post(f"{URL}/api/v1/user/{LOGIN}/key/renew", auth=auth)
        if response.status_code != 200 or not response.text.strip():
            sys.exit(
                f"thehive-init: key renewal failed: {response.status_code} {response.text[:300]}"
            )
        key = response.text.strip()
        if not key_works(client, key):
            sys.exit("thehive-init: the new key does not authenticate")
        KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        KEY_FILE.write_text(key + "\n")
        # The analyst runs as another user (10001) and only needs to read it.
        KEY_FILE.chmod(0o644)
        say(f"API key for {LOGIN} written to {KEY_FILE}")


if __name__ == "__main__":
    main()
