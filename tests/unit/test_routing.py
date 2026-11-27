"""Unit tests for deterministic project routing."""

from pathlib import Path
from jvc.configuration import Route
from jvc.contracts import ContractError
from jvc.routing import alias_present, format_human, normalize, resolve_query


def test_normalize():
    assert normalize("  My-Project_123 ! ") == "my project 123"
    assert normalize("hello   world") == "hello world"


def test_alias_present():
    assert alias_present("please work on app features", "app")
    assert alias_present("app", "app")
    assert not alias_present("apples are great", "app")
    assert not alias_present("pineapple juice", "app")


def test_contracts_load_only_after_route_selection(tmp_path, monkeypatch):
    frontend_root = tmp_path / "frontend"
    backend_root = tmp_path / "backend"
    routes = [
        Route(
            project_id="frontend-app",
            aliases=("frontend", "web", "ui"),
            root=frontend_root,
            startup=("AGENTS.md", "CONTEXT.md", "HANDOFF.md"),
            handoff="HANDOFF.md",
            status="active",
        ),
        Route(
            project_id="backend-api",
            aliases=("backend", "api", "server"),
            root=backend_root,
            startup=("AGENTS.md", "CONTEXT.md", "HANDOFF.md"),
            handoff="HANDOFF.md",
            status="active",
        ),
    ]

    def reject_contract_load(path):
        raise AssertionError(f"execution contract was read before route selection: {path}")

    monkeypatch.setattr("jvc.routing.load_contract", reject_contract_load)

    unknown = resolve_query("deploy mobile client", routes)
    assert unknown["status"] == "UNKNOWN"
    assert unknown["routes"] == []

    ambiguous = resolve_query("inspect frontend backend", routes)
    assert ambiguous["status"] == "AMBIGUOUS"
    assert [route["project_id"] for route in ambiguous["routes"]] == [
        "frontend-app",
        "backend-api",
    ]
    assert ambiguous["routes"][0]["root"] == str(frontend_root)
    assert ambiguous["routes"][0]["startup"] == [
        str(frontend_root / "AGENTS.md"),
        str(frontend_root / "CONTEXT.md"),
        str(frontend_root / "HANDOFF.md"),
    ]
    assert ambiguous["routes"][0]["execution"]["status"] == "NOT_LOADED"
    assert "runtime: NOT_LOADED" in format_human(ambiguous)
    assert "clarification or hold" in ambiguous["message"]
    assert "inbox item only if the user asks" in ambiguous["message"]

    loaded_paths = []

    def reject_invalid_contract(path):
        loaded_paths.append(path)
        raise ContractError("synthetic contract failure")

    monkeypatch.setattr("jvc.routing.load_contract", reject_invalid_contract)

    routed = resolve_query("inspect frontend", routes)
    assert routed["status"] == "ROUTED"
    assert routed["routes"][0]["execution"]["status"] == "INVALID"
    assert loaded_paths == [frontend_root / "AGENTS.md"]

    loaded_paths.clear()
    multi_route = resolve_query("integrate frontend and backend", routes)
    assert multi_route["status"] == "MULTI_ROUTE"
    assert [route["execution"]["status"] for route in multi_route["routes"]] == [
        "INVALID",
        "INVALID",
    ]
    assert loaded_paths == [
        frontend_root / "AGENTS.md",
        backend_root / "AGENTS.md",
    ]


def test_routing_resolution(tmp_path):
    routes = [
        Route(
            project_id="frontend-app",
            aliases=("frontend", "web", "ui"),
            root=tmp_path / "frontend",
            startup=("AGENTS.md", "CONTEXT.md", "HANDOFF.md"),
            handoff="HANDOFF.md",
            status="active",
        ),
        Route(
            project_id="backend-api",
            aliases=("backend", "api", "server"),
            root=tmp_path / "backend",
            startup=("AGENTS.md", "CONTEXT.md", "HANDOFF.md"),
            handoff="HANDOFF.md",
            status="active",
        ),
    ]

    # 1. Single match -> ROUTED
    r1 = resolve_query("fix button on frontend", routes)
    assert r1["status"] == "ROUTED"
    assert r1["routes"][0]["project_id"] == "frontend-app"

    # 2. Unknown -> UNKNOWN
    r2 = resolve_query("deploy mobile client", routes)
    assert r2["status"] == "UNKNOWN"
    assert len(r2["routes"]) == 0

    # 3. Ambiguous without multi marker -> AMBIGUOUS
    r3 = resolve_query("inspect frontend backend", routes)
    assert r3["status"] == "AMBIGUOUS"
    assert len(r3["routes"]) == 2

    # 4. Multi-route with marker -> MULTI_ROUTE
    r4 = resolve_query("integrate frontend and backend", routes)
    assert r4["status"] == "MULTI_ROUTE"
    assert len(r4["routes"]) == 2

    # 5. Exact project_id match
    r5 = resolve_query("status of backend-api", routes)
    assert r5["status"] == "ROUTED"
    assert r5["routes"][0]["project_id"] == "backend-api"
