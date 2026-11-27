"""Unit tests for project continuity, state revision CAS, and handoff integrity."""

import pytest
from jvc.continuity.state import ConflictError, ContinuityError, ContinuityManager
from jvc.policy.authority import sha256_file


def test_continuity_lifecycle(tmp_path):
    handoff = tmp_path / "HANDOFF.md"
    handoff.write_text("# Initial Handoff\n", encoding="utf-8")
    h_sha1 = sha256_file(handoff)

    cm = ContinuityManager(tmp_path)
    assert not cm.is_initialized()

    # 1. Init
    init_res = cm.init("test-proj")
    assert init_res["status"] == "PASS"
    assert cm.is_initialized()
    state = cm.load_state()
    assert state["metadata_revision"] == 1
    assert state["handoff_sha256"] == h_sha1

    # 2. Advance revision with checkpoint
    cp1 = cm.checkpoint(
        expected_handoff_sha256=h_sha1,
        payload={"task": "first step complete"},
        expected_metadata_revision=1,
    )
    assert cp1["metadata_revision"] == 2

    # 3. Conflict detection on stale revision
    with pytest.raises(ConflictError, match="metadata revision conflict"):
        cm.checkpoint(
            expected_handoff_sha256=h_sha1,
            payload={"task": "stale step"},
            expected_metadata_revision=1,  # Stale! Current is 2
        )

    # 4. Conflict detection on handoff drift
    handoff.write_text("# Externally Updated Handoff\n", encoding="utf-8")
    with pytest.raises(ConflictError, match="handoff SHA-256 conflict"):
        cm.checkpoint(
            expected_handoff_sha256=h_sha1,  # Stale handoff hash!
            payload={"task": "step 3"},
            expected_metadata_revision=2,
        )

    # 5. Reconcile handoff
    h_sha2 = sha256_file(handoff)
    rec = cm.reconcile_handoff(
        expected_handoff_sha256=h_sha1,
        observed_handoff_sha256=h_sha2,
        payload={"reason": "external edit adopted"},
        expected_metadata_revision=2,
    )
    assert rec["metadata_revision"] == 3

    # 6. Verify health
    v = cm.verify()
    assert v["status"] == "PASS"
    assert v["metadata_revision"] == 3


def _initialized_continuity_for_validation(tmp_path):
    handoff = tmp_path / "HANDOFF.md"
    handoff.write_text("# Initial Handoff\n", encoding="utf-8")
    cm = ContinuityManager(
        tmp_path, lock_dir=tmp_path.parent / f"{tmp_path.name}-locks"
    )
    cm.init("test-proj")
    return cm, handoff


def _save_continuity_state(cm, state):
    import json

    cm.state_file.write_text(json.dumps(state), encoding="utf-8")


@pytest.mark.parametrize("bad_bytes", [b"{", b"[]", b"\xff"])
def test_verify_fails_closed_on_unreadable_or_nonobject_state(tmp_path, bad_bytes):
    cm, _ = _initialized_continuity_for_validation(tmp_path)
    cm.state_file.write_bytes(bad_bytes)

    result = cm.verify()

    assert result["status"] == "FAIL"
    with pytest.raises(ContinuityError):
        cm.record_decision("must-not-write", 1, {"note": "blocked"})
    assert not (cm.decisions_dir / "must-not-write.json").exists()
    assert cm.state_file.read_bytes() == bad_bytes


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 1),
        ("schema_version", True),
        ("project_id", ""),
        ("metadata_revision", 0),
        ("metadata_revision", True),
        ("metadata_revision", "1"),
        ("handoff_sha256", "not-a-hash"),
    ],
)
def test_verify_fails_closed_on_invalid_state_fields(tmp_path, field, value):
    cm, _ = _initialized_continuity_for_validation(tmp_path)
    state = cm.load_state()
    state[field] = value
    _save_continuity_state(cm, state)

    assert cm.verify()["status"] == "FAIL"


def test_verify_fails_when_handoff_pin_is_missing_or_null(tmp_path):
    cm, _ = _initialized_continuity_for_validation(tmp_path)
    state = cm.load_state()
    del state["handoff_sha256"]
    _save_continuity_state(cm, state)
    assert cm.verify()["status"] == "FAIL"
    with pytest.raises(ContinuityError):
        cm.checkpoint(
            expected_handoff_sha256=sha256_file(tmp_path / "HANDOFF.md"),
            payload={"summary": "must not advance an unpinned state"},
            expected_metadata_revision=1,
        )

    state["handoff_sha256"] = None
    _save_continuity_state(cm, state)
    assert cm.verify()["status"] == "FAIL"


def test_mutation_fails_closed_on_invalid_revision_without_writing(tmp_path):
    cm, _ = _initialized_continuity_for_validation(tmp_path)
    state = cm.load_state()
    state["metadata_revision"] = True
    _save_continuity_state(cm, state)
    corrupt_bytes = cm.state_file.read_bytes()

    with pytest.raises(ContinuityError):
        cm.record_decision("must-not-write", 1, {"note": "blocked"})

    assert not (cm.decisions_dir / "must-not-write.json").exists()
    assert cm.state_file.read_bytes() == corrupt_bytes


def test_load_state_allows_extension_fields_and_verify_reports_drift(tmp_path):
    cm, handoff = _initialized_continuity_for_validation(tmp_path)
    state = cm.load_state()
    state["future_extension"] = {"note": "preserve unknown fields"}
    _save_continuity_state(cm, state)
    assert cm.load_state()["future_extension"] == {"note": "preserve unknown fields"}
    assert cm.verify()["status"] == "PASS"

    handoff.write_text("# Changed Handoff\n", encoding="utf-8")
    assert cm.verify()["status"] == "DRIFT"


def test_init_without_handoff_remains_loadable_but_unverified(tmp_path):
    cm = ContinuityManager(
        tmp_path, lock_dir=tmp_path.parent / f"{tmp_path.name}-locks"
    )
    assert cm.init("test-proj")["status"] == "PASS"
    assert cm.load_state()["handoff_sha256"] is None
    assert cm.verify()["status"] == "FAIL"


def test_verify_returns_fail_when_state_read_is_unavailable(tmp_path, monkeypatch):
    from pathlib import Path

    cm, _ = _initialized_continuity_for_validation(tmp_path)
    real_read_text = Path.read_text

    def deny_state_read(path, *args, **kwargs):
        if path == cm.state_file:
            raise PermissionError("state file unavailable")
        return real_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", deny_state_read)
    assert cm.verify()["status"] == "FAIL"


@pytest.mark.parametrize(
    "field",
    [
        "schema_version",
        "project_id",
        "metadata_revision",
        "persistence",
        "privacy",
        "active_workstream",
    ],
)
def test_load_state_rejects_missing_required_fields(tmp_path, field):
    cm, _ = _initialized_continuity_for_validation(tmp_path)
    state = cm.load_state()
    del state[field]
    _save_continuity_state(cm, state)

    with pytest.raises(ContinuityError):
        cm.load_state()
    assert cm.verify()["status"] == "FAIL"


def test_verify_fails_when_handoff_file_is_missing(tmp_path):
    cm, handoff = _initialized_continuity_for_validation(tmp_path)
    handoff.unlink()
    assert cm.verify()["status"] == "FAIL"


@pytest.mark.parametrize(
    ("project_id", "persistence", "privacy"),
    [
        ("", "git", "standard"),
        ("test-proj", "", "standard"),
        ("test-proj", "git", ""),
    ],
)
def test_init_rejects_invalid_state_fields_before_creating_state(
    tmp_path, project_id, persistence, privacy
):
    (tmp_path / "HANDOFF.md").write_text("# Handoff\n", encoding="utf-8")
    cm = ContinuityManager(
        tmp_path, lock_dir=tmp_path.parent / f"{tmp_path.name}-locks"
    )

    with pytest.raises(ContinuityError):
        cm.init(project_id, persistence=persistence, privacy=privacy)

    assert not cm.continuity_dir.exists()
