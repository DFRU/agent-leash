import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_leash import EvidenceLog, Leash, Scope, ScopeViolation, verify


@pytest.fixture
def setup(tmp_path):
    key = Ed25519PrivateKey.generate()
    log_path = tmp_path / "log.jsonl"
    scope = Scope(allowed_tools={"echo": None, "mail": lambda a: a["to"].endswith("@ok.example")})
    tools = {"echo": lambda text: text, "mail": lambda to: f"sent {to}", "delete_all": lambda: "gone"}
    return Leash(scope, EvidenceLog(log_path, key), tools), log_path, key.public_key()


def test_allowed_call_runs_and_is_logged(setup):
    leash, path, pub = setup
    assert leash.call("echo", text="hi") == "hi"
    assert verify(path, pub)[0]


def test_unlisted_tool_is_blocked_before_running(setup):
    leash, path, pub = setup
    with pytest.raises(ScopeViolation):
        leash.call("delete_all")
    rec = json.loads(path.read_text().splitlines()[-1])
    assert rec["event"]["decision"] == "block"


def test_argument_check_blocks_out_of_scope_args(setup):
    leash, _, _ = setup
    with pytest.raises(ScopeViolation):
        leash.call("mail", to="x@evil.example")
    assert leash.call("mail", to="a@ok.example") == "sent a@ok.example"


def test_edited_record_is_detected(setup):
    leash, path, pub = setup
    leash.call("echo", text="a")
    leash.call("echo", text="b")
    lines = path.read_text().splitlines()
    lines[0] = lines[0].replace('"a"', '"z"')
    path.write_text("\n".join(lines) + "\n")
    ok, msg = verify(path, pub)
    assert not ok and "record 1" in msg


def test_deleted_record_is_detected(setup):
    leash, path, pub = setup
    for t in "abc":
        leash.call("echo", text=t)
    lines = path.read_text().splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n")
    ok, msg = verify(path, pub)
    assert not ok and "chain broken" in msg


def test_wrong_key_fails(setup):
    leash, path, _ = setup
    leash.call("echo", text="a")
    assert not verify(path, Ed25519PrivateKey.generate().public_key())[0]


def test_new_process_continues_chain_from_disk(setup, tmp_path):
    leash, path, pub = setup
    leash.call("echo", text="a")
    # Simulate a restart: a fresh EvidenceLog must pick up the chain head from disk.
    leash.log = EvidenceLog(path, leash.log.key)
    leash.call("echo", text="b")
    assert verify(path, pub)[0]
