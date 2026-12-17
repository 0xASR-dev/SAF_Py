"""
Risk score: worst severity sets the band, more findings move the score
up inside that band, and every caller uses the same function.
"""

import pytest

from saf_py.utils.helpers import risk_score, risk_level
from saf_py.modules.reporting import ReportGenerator
from saf_py.modules.scanner import VulnerabilityMapper


def counts(**kw):
    return {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0, **kw}


@pytest.mark.parametrize('c, expected', [
    (counts(), 0.0),
    (counts(INFO=50), 0.0),          # open ports alone are not risk
    (counts(LOW=1), 2.5),
    (counts(MEDIUM=1), 4.5),
    (counts(HIGH=1), 6.5),
    (counts(CRITICAL=1), 8.5),
])
def test_single_finding_sets_band_floor(c, expected):
    assert risk_score(c) == expected


def test_more_findings_raise_score_within_band():
    assert risk_score(counts(HIGH=1)) < risk_score(counts(HIGH=3)) < risk_score(counts(HIGH=3, MEDIUM=5))


@pytest.mark.parametrize('c, band', [
    (counts(HIGH=200, MEDIUM=500), 'HIGH'),
    (counts(MEDIUM=500, LOW=500), 'MEDIUM'),
    (counts(LOW=500, INFO=500), 'LOW'),
])
def test_many_lesser_findings_never_reach_next_band(c, band):
    assert risk_level(risk_score(c)) == band


def test_critical_caps_at_ten():
    assert risk_score(counts(CRITICAL=100)) == 10.0


def test_one_critical_outranks_many_highs():
    assert risk_score(counts(CRITICAL=1)) > risk_score(counts(HIGH=100))


@pytest.mark.parametrize('score, level', [
    (0, 'MINIMAL'), (2.5, 'LOW'), (4.5, 'MEDIUM'), (6.5, 'HIGH'), (8.5, 'CRITICAL'), (10, 'CRITICAL'),
])
def test_risk_level(score, level):
    assert risk_level(score) == level


def test_lowercase_or_missing_keys_are_tolerated():
    assert risk_score({'high': 1}) == 6.5
    assert risk_score({}) == 0.0


def test_report_and_mapper_use_shared_score(tmp_path):
    findings = [{'title': 't', 'description': 'd', 'severity': 'HIGH'}]
    report = ReportGenerator({'formats': ['json']}).run(findings=findings, output_path=str(tmp_path / 'r'))
    assert report['risk_score'] == 6.5 and report['risk_level'] == 'HIGH'

    mapped = VulnerabilityMapper().run({'target': 't', 'open_ports': [
        {'port': 3306, 'service': 'MySQL'}]})
    assert mapped['risk_score'] == risk_score(mapped['severity_counts'])
    assert mapped['risk_level'] == 'CRITICAL'
