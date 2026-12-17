"""
ML anomaly detection as used by the web app: meaningful features, one
finding per log line with the line as evidence, capped severity, and the
log-analysis scan option.
"""

from pathlib import Path

import pandas as pd

from saf_py.modules.ml_engine import AnomalyDetector
from saf_py.modules.log_analyzer import LogParser
from api.routes import scans

LOGS = Path(__file__).parent.parent / 'data' / 'sample_logs'


def access_df():
    return LogParser().run(str(LOGS / 'access.log'))['dataframe']


def test_line_number_is_not_a_feature():
    cols = AnomalyDetector()._extract_numeric_features(access_df())
    assert 'line_number' not in cols
    assert {'ip_request_count', 'path_length', 'status_num', 'size_num'} <= set(cols)


def test_auth_log_gets_failure_feature():
    df = LogParser().run(str(LOGS / 'auth.log'))['dataframe']
    assert 'is_failure' in AnomalyDetector()._extract_numeric_features(df)


def test_one_finding_per_line_with_log_evidence_and_capped_severity():
    df = access_df()
    result = AnomalyDetector().run(df)
    findings = result['findings']
    assert findings, 'expected some anomalies in the sample access log'

    lines = [f['metadata']['line_number'] for f in findings]
    assert len(lines) == len(set(lines)), 'a line was reported more than once'
    for f in findings:
        assert f['severity'] in ('LOW', 'MEDIUM')  # ML is probabilistic: never raises alerts
        assert f['category'] == 'ml_anomaly'
        assert f['evidence'] in set(df['raw'])     # the actual log line
        assert f['metadata']['methods']
    assert result['total_anomalies'] == len(findings)


def test_numeric_input_still_works():
    data = pd.DataFrame({'a': [1, 1, 1, 1, 1, 1, 1, 1, 1, 50.0]})
    result = AnomalyDetector().run(data)
    assert result['total_anomalies'] >= 1


def test_log_scan_runs_ml_only_when_asked():
    path = str(LOGS / 'access.log')
    plain = scans.run_log_analysis(path, {})
    with_ml = scans.run_log_analysis(path, {'ml': True})
    assert not any(f.get('category') == 'ml_anomaly' for f in plain)
    ml = [f for f in with_ml if f.get('category') == 'ml_anomaly']
    assert ml and len(with_ml) == len(plain) + len(ml)
