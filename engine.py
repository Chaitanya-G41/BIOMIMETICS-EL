"""Deterministic, synthetic immune-surveillance teaching experiment."""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

FEATURES = ['connections', 'ports', 'failure_ratio', 'megabytes']

def normal(rng, n):
    return np.column_stack([rng.poisson(15, n) + 1, rng.integers(1, 5, n),
                            rng.uniform(0, .08, n), rng.uniform(.5, 12, n)])

def experiment(seed=42):
    rng = np.random.default_rng(seed)
    train = pd.DataFrame(normal(rng, 1000), columns=FEATURES)
    calibration = pd.DataFrame(normal(rng, 300), columns=FEATURES)
    blocks = []
    for scenario, malicious in [('Browsing', False), ('Backup', False),
                                 ('Port scan', True), ('Browsing', False),
                                 ('Repeat scan', True)]:
        x = normal(rng, 30)
        if scenario == 'Backup':
            x[:, 3] = rng.uniform(200, 400, 30)
        if malicious:
            x[:, 0] = rng.integers(120, 200, 30)
            x[:, 1] = rng.integers(40, 90, 30)
            x[:, 2] = rng.uniform(.65, .95, 30)
        block = pd.DataFrame(x, columns=FEATURES)
        block['scenario'], block['malicious'] = scenario, malicious
        blocks.append(block)
    data = pd.concat(blocks, ignore_index=True)
    data.index.name = 'window'
    return train, calibration, data

class Detector:
    def __init__(self, train, calibration, quantile=.99, port_threshold=20, failure_threshold=.5):
        self.port_threshold = port_threshold
        self.failure_threshold = failure_threshold
        self.scaler = StandardScaler().fit(train[FEATURES])
        self.model = IsolationForest(random_state=7, n_estimators=100).fit(
            self.scaler.transform(train[FEATURES]))
        self.threshold = float(np.quantile(-self.model.score_samples(
            self.scaler.transform(calibration[FEATURES])), quantile))

    def score(self, records):
        # Labels and scenario names are never consulted by detection.
        result = records.copy()
        result['anomaly'] = -self.model.score_samples(self.scaler.transform(records[FEATURES]))
        result['baseline_alert'] = result.anomaly > self.threshold
        result['fanout_danger'] = records.ports >= self.port_threshold
        result['failure_danger'] = records.failure_ratio >= self.failure_threshold
        result['safe_context'] = (records.ports <= 4) & (records.failure_ratio < .1)
        result['immune_alert'] = result.baseline_alert & result.fanout_danger & result.failure_danger
        result['decision'] = np.where(result.immune_alert, 'High risk',
                                      np.where(result.baseline_alert, 'Review', 'Normal'))
        return result

    def matches(self, records, memories):
        if not memories:
            return np.zeros(len(records), dtype=bool)
        # Bounded feature scales prevent the very narrow normal distribution
        # from dominating similarity. Matching is explicitly a heuristic.
        scale = np.array([200, 100, 1, 400])
        x = records[FEATURES].to_numpy() / scale
        prototypes = np.array([m['features'] for m in memories]) / scale
        distances = np.sqrt(((x[:, None] - prototypes[None, :]) ** 2).mean(axis=2))
        return distances.min(axis=1) <= .15

def metrics(truth, predictions):
    truth, predictions = np.asarray(truth, bool), np.asarray(predictions, bool)
    tp = int((truth & predictions).sum())
    fp = int((~truth & predictions).sum())
    fn = int((truth & ~predictions).sum())
    return {'Detected attacks': tp, 'Missed attacks': fn, 'False alerts': fp,
            'Precision': round(tp / max(tp + fp, 1), 3),
            'Recall': round(tp / max(tp + fn, 1), 3)}
