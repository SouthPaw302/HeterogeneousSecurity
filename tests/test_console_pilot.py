import unittest
from hs_console.pilot import exercise

class PilotTests(unittest.TestCase):
    def test_gateway_and_recovery_drill(self):
        rows,drills=exercise()
        self.assertEqual((rows['alpha']['attempts'],rows['alpha']['committed'],rows['alpha']['observed_denials']),(5,1,4))
        self.assertEqual((rows['beta']['attempts'],rows['beta']['committed'],rows['beta']['observed_denials']),(6,3,3))
        self.assertEqual(sum(m['unexpected'] for m in rows.values()),0)
        self.assertEqual(drills['recovery_passed'],drills['recovery_checks'])
        self.assertGreater(drills['recovery_checks'],0)
