import hashlib
from pathlib import Path

import jvc.policy.drift as drift_module
from jvc.policy.drift import check_pinned_files


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_matching_pins_pass_and_accept_uppercase_hashes(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    target = root / "src" / "module.py"
    target.parent.mkdir()
    target.write_bytes(b"stable source")

    result = check_pinned_files(root, {"src/module.py": _sha(b"stable source").upper()})

    assert result == {"status": "PASS", "findings": []}


def test_changed_and_missing_pins_report_drift_in_sorted_order(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "z.txt").write_bytes(b"changed")

    result = check_pinned_files(
        root,
        {
            "z.txt": _sha(b"expected"),
            "a.txt": _sha(b"missing"),
        },
    )

    assert result == {
        "status": "DRIFT",
        "findings": [
            {"path": "a.txt", "reason": "missing"},
            {"path": "z.txt", "reason": "hash mismatch"},
        ],
    }


def test_pin_results_are_deterministic_regardless_of_input_order(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "b.txt").write_bytes(b"changed")
    (root / "a.txt").write_bytes(b"changed")
    first = {"b.txt": _sha(b"wanted"), "a.txt": _sha(b"wanted")}
    second = {"a.txt": _sha(b"wanted"), "b.txt": _sha(b"wanted")}

    assert check_pinned_files(root, first) == check_pinned_files(root, second)


def test_empty_and_malformed_pin_sets_fail_closed(tmp_path):
    root = tmp_path / "project"
    root.mkdir()

    assert check_pinned_files(root, {}) == {
        "status": "FAIL",
        "findings": [{"path": "<pins>", "reason": "empty pin set"}],
    }
    for pins in (None, [], {"file.txt": True}, {"file.txt": "not-a-hash"}, {3: _sha(b"x")}):
        result = check_pinned_files(root, pins)
        assert result["status"] == "FAIL"
        assert result["findings"]


def test_invalid_hash_does_not_read_target(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    (root / "file.txt").write_bytes(b"content")

    def unexpected_read(self):
        raise AssertionError("invalid pins must be rejected before reading")

    monkeypatch.setattr(Path, "read_bytes", unexpected_read)
    result = check_pinned_files(root, {"file.txt": "g" * 64})

    assert result == {
        "status": "FAIL",
        "findings": [{"path": "file.txt", "reason": "invalid hash"}],
    }


def test_invalid_and_secret_paths_are_denied_without_reading(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    (root / ".env").write_text("private value", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")

    def unexpected_read(self):
        raise AssertionError("denied paths must not be read")

    monkeypatch.setattr(Path, "read_bytes", unexpected_read)
    result = check_pinned_files(
        root,
        {
            "../outside.txt": _sha(b"outside"),
            ".env": _sha(b"private value"),
        },
    )

    assert result["status"] == "FAIL"
    assert result["findings"] == [
        {"path": "<invalid>", "reason": "invalid path"},
        {"path": "<denied>", "reason": "secret path denied"},
    ]
    assert str(outside) not in repr(result)
    assert "private value" not in repr(result)


def test_control_plane_pins_are_allowed_to_host_checker(tmp_path):
    root = tmp_path / "project"
    target = root / ".continuity" / "state.json"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"host-owned state")

    result = check_pinned_files(root, {".continuity/state.json": _sha(b"host-owned state")})

    assert result == {"status": "PASS", "findings": []}


def test_read_errors_fail_with_bounded_generic_reason(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    target = root / "file.txt"
    target.write_bytes(b"content")
    original_read_bytes = Path.read_bytes

    def inaccessible(self):
        if self == target.resolve():
            raise PermissionError("private exception detail")
        return original_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", inaccessible)
    result = check_pinned_files(root, {"file.txt": _sha(b"content")})

    assert result == {
        "status": "FAIL",
        "findings": [{"path": "file.txt", "reason": "unreadable"}],
    }
    assert "private exception detail" not in repr(result)
    assert str(target) not in repr(result)


def test_invalid_root_fails_closed(tmp_path):
    result = check_pinned_files(tmp_path / "missing-root", {"file.txt": _sha(b"x")})

    assert result == {
        "status": "FAIL",
        "findings": [{"path": "<root>", "reason": "invalid root"}],
    }


def test_read_only_check_does_not_mutate_filesystem(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    target = root / "file.txt"
    target.write_bytes(b"content")
    before = {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file()}

    result = check_pinned_files(root, {"file.txt": _sha(b"content")})

    after = {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file()}
    assert result["status"] == "PASS"
    assert after == before



def test_resolved_symlink_targets_are_denied_before_reading(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    secret = root / ".env"
    secret.write_text("private value", encoding="utf-8")
    original_canonical_target = drift_module.canonical_target

    def resolve_link(root_arg, relative_path):
        if relative_path == "secret-alias.txt":
            return secret, ".env"
        if relative_path == "escape-link.txt":
            raise ValueError("resolved target escapes root")
        return original_canonical_target(root_arg, relative_path)

    def unexpected_read(self):
        raise AssertionError("rejected resolved targets must not be read")

    monkeypatch.setattr(drift_module, "canonical_target", resolve_link)
    monkeypatch.setattr(Path, "read_bytes", unexpected_read)
    result = check_pinned_files(
        root,
        {
            "secret-alias.txt": _sha(b"private value"),
            "escape-link.txt": _sha(b"outside"),
        },
    )

    assert result == {
        "status": "FAIL",
        "findings": [
            {"path": "<invalid>", "reason": "invalid path"},
            {"path": "<denied>", "reason": "secret path denied"},
        ],
    }
    assert "private value" not in repr(result)
