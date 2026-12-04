import unittest
import numpy as np
from engine import Detector, FEATURES, experiment

class ExperimentTests(unittest.TestCase):
    def setUp(self):
        train, calibration, self.data = experiment()
        self.detector = Detector(train, calibration)

    def test_labels_cannot_change_detection(self):
        original = self.detector.score(self.data)
        changed = self.data.copy()
        changed['malicious'] = ~changed.malicious
        changed['scenario'] = 'anything'
        np.testing.assert_array_equal(original.immune_alert, self.detector.score(changed).immune_alert)

    def test_demo_distinguishes_backup_and_scan(self):
        result = self.detector.score(self.data)
        self.assertTrue(result[result.scenario == 'Backup'].baseline_alert.any())
        self.assertFalse(result[result.scenario == 'Backup'].immune_alert.any())
        self.assertTrue(result[result.malicious].immune_alert.all())

    def test_memory_requires_prototype(self):
        self.assertFalse(self.detector.matches(self.data, []).any())
        memory = [{'features': self.data.loc[60, FEATURES].tolist()}]
        self.assertTrue(self.detector.matches(self.data.iloc[60:61], memory)[0])
        self.assertFalse(self.detector.matches(self.data.iloc[:30], memory).any())

if __name__ == '__main__':
    unittest.main()
