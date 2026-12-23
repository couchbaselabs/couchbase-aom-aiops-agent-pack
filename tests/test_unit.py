"""The pack on its own: catalog, statistics, correlation. No AOM needed."""
import pytest

from aiops_pack import catalog
from aiops_pack.agents import correlate_alerts, go_duration_seconds
from aiops_pack.evaluate import evaluate


def test_catalog_loads_and_is_consistent():
    checks, diags, runbooks, prompts = (catalog.load_checks(), catalog.load_diagnostics(),
                                        catalog.load_runbooks(), catalog.load_prompts())
    assert {c["kind"] for c in checks.values()} == {"anomaly", "threshold", "forecast"}
    assert "longest_running_requests" in diags and "rca_summary" in prompts
    for rb in runbooks.values():
        assert rb["verify"]["check"] in checks, "a runbook must verify with a check that exists"
    assert catalog.catalog_version()


def test_diagnostics_must_be_read_only(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "bad.sqlpp").write_text("/*\nname: bad\n*/\nSELECT 1; DELETE FROM `orders`")
    with pytest.raises(catalog.CatalogError):
        catalog.load_diagnostics(tmp_path)
    (tools / "bad.sqlpp").write_text("/*\nname: bad\n*/\nDELETE FROM system:active_requests")
    with pytest.raises(catalog.CatalogError):
        catalog.load_diagnostics(tmp_path)


def _instant(values):
    return lambda q: next((v for k, v in values.items() if q.startswith(k)), None)


def test_anomaly_needs_both_sigma_and_delta():
    check = {"id": "c", "title": "t", "service": "query", "kind": "anomaly", "promql": "x{$sel}",
             "baseline": {"min_sigma": 3, "min_delta": 10}}
    firing = evaluate(check, _instant({"avg_over_time": 20, "stddev_over_time": 5, "x": 100}), 'cluster="a"')
    assert firing["firing"] and firing["sigma"] == 16 and firing["queries"]["current"] == 'x{cluster="a"}'
    # far out in sigma terms, but the absolute change is too small to matter
    quiet = evaluate(check, _instant({"avg_over_time": 20, "stddev_over_time": 0.1, "x": 22}))
    assert not quiet["firing"]
    assert evaluate(check, _instant({}))["status"] == "no_data"


def test_forecast_hours_to_limit():
    up = {"id": "d", "title": "t", "service": "data", "kind": "forecast", "promql": "disk",
          "forecast": {"direction": "up", "limit_from": "cap", "warn_within_hours": 72}}
    r = evaluate(up, _instant({"deriv": 1000.0, "disk": 64_000_000}), limits={"cap": 100_000_000})
    assert r["hours_to_limit"] == 10 and r["firing"]
    flat = evaluate(up, _instant({"deriv": 0.0, "disk": 64_000_000}), limits={"cap": 100_000_000})
    assert flat["hours_to_limit"] is None and not flat["firing"]
    assert evaluate(up, _instant({"disk": 1}), limits={})["status"] == "no_limit"


def test_correlation_puts_the_dependency_at_the_root():
    alerts = [
        {"alertname": "AppErrors", "service": "app", "instance": "api", "starts_at": "2026-01-01T10:03:00Z"},
        {"alertname": "QueryLatency", "service": "n1ql", "instance": "q1", "starts_at": "2026-01-01T10:01:00Z"},
        {"alertname": "QueryLatency", "service": "query", "instance": "q2", "starts_at": "2026-01-01T10:01:15Z"},
        {"alertname": "IndexCPU", "service": "index", "instance": "i1", "starts_at": "2026-01-01T10:00:00Z"},
        {"alertname": "XDCRLag", "service": "xdcr", "instance": "d1", "starts_at": "2026-01-01T09:00:00Z"},
    ]
    topo = {"nodes": [{"hostname": "i1:8091", "services": ["index"]}]}
    groups = correlate_alerts(alerts, topo)
    main = next(g for g in groups if g["root_alert"]["alertname"] == "IndexCPU")
    assert main["alert_count"] == 4 and main["root_node_runs_service"]
    assert {a["alertname"] for a in main["downstream"]} == {"QueryLatency", "AppErrors"}
    assert len(groups) == 2, "an unrelated alert stays its own incident"


def test_an_alert_that_started_well_before_the_root_is_not_explained_by_it():
    alerts = [
        {"alertname": "QueryLatency", "service": "query", "instance": "q1", "starts_at": "2026-01-01T08:00:00Z"},
        {"alertname": "IndexCPU", "service": "index", "instance": "i1", "starts_at": "2026-01-01T10:00:00Z"},
    ]
    assert len(correlate_alerts(alerts)) == 2


def test_go_durations():
    assert go_duration_seconds("14m52.3s") == pytest.approx(892.3)
    assert go_duration_seconds("1h2m") == 3720
    assert go_duration_seconds("250ms") == pytest.approx(0.25)
