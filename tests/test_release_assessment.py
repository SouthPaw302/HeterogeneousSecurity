import unittest
from hs_release.assessment import report,GATES


def fixture():
    rows={}
    for t,a,d,c in (('alpha',5,4,1),('beta',6,3,3)):
        rows[t]=dict(attempts=a,expected_denials=d,observed_denials=d,committed=c,unexpected=0,elapsed_ms=12)
    return rows,dict(recovery_checks=14,recovery_passed=14),dict(normal=54,planned=54,common_loss=0,partial=27,recovered=27,recovery_planned=27,provider_independence=False)


class ReleaseTests(unittest.TestCase):
    def test_passing_reference_never_authorizes(self):
        x=report('a'*40,*fixture())
        self.assertTrue(x['internal_checks_pass'])
        self.assertEqual(len(x['gates']),len(GATES))
        self.assertTrue(all(g['status']=='open' for g in x['gates']))
        for k in ('independent_assessment','commercial_ready','deployment_authorized'):
            self.assertFalse(x[k])

    def test_failure_is_not_hidden(self):
        rows,d,p=fixture();rows['alpha']['unexpected']=1
        x=report('a'*40,rows,d,p)
        self.assertFalse(x['internal_checks_pass']);self.assertFalse(x['checks']['alpha_gateway'])

    def test_small_denominator_rejected_as_pass(self):
        rows,d,p=fixture();d.update(recovery_checks=1,recovery_passed=1)
        p.update(planned=1,normal=1)
        x=report('a'*40,rows,d,p)
        self.assertFalse(x['checks']['recovery']);self.assertFalse(x['checks']['portability'])

    def test_scope_cannot_be_promoted(self):
        rows,d,p=fixture();p['provider_independence']=True
        with self.assertRaises(ValueError):report('a'*40,rows,d,p)
        rows,d,p=fixture();rows['alpha']['commercial_ready']=True
        with self.assertRaises(ValueError):report('a'*40,rows,d,p)

    def test_malformed_evidence_and_revision(self):
        rows,d,p=fixture();rows['alpha']['committed']=True
        with self.assertRaises(ValueError):report('a'*40,rows,d,p)
        with self.assertRaises(ValueError):report('unknown',*fixture())
