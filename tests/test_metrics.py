from apishield.gateway import Policy
from apishield.metrics import compute, passed

from conftest import ROOT


def test_lab_metrics_pass():
    m = compute(ROOT)
    assert passed(m), m
    assert m["fuzzer"]["tp"] == 7 and m["fuzzer"]["tn"] > 20
    assert m["traffic_without_gateway"]["attacks_succeeded"] > 0 and m["traffic_without_gateway"]["sensitive_leaks"] > 0


def test_metric_fails_with_a_permissive_policy():
    """Con un límite de intentos demasiado alto, la fuerza bruta del tráfico acierta y la métrica debe fallar."""
    m = compute(ROOT, policy=Policy(login_failures=1000))
    assert not passed(m)
    assert m["traffic_with_gateway"]["by_kind"]["fuerza_bruta"]["succeeded"] == 1


def test_metric_fails_if_truth_does_not_match(tmp_path):
    """Si la lista de fallas sembradas no coincide con lo que encuentra el fuzzer, la métrica debe fallar."""
    truth = (ROOT / "demo" / "target" / "vulns.yml").read_text(encoding="utf-8")
    bad = tmp_path / "vulns.yml"
    bad.write_text(truth.replace('  - { category: entrada, method: GET, path: /products }\n', ""), encoding="utf-8")
    m = compute(ROOT, truth_path=bad)
    assert not passed(m) and m["fuzzer"]["fp_items"] == ["entrada GET /products"]
