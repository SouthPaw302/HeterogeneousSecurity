import unittest
from hs_product.policy import FEATURES, check_health, check_run

class GatePolicyTests(unittest.TestCase):
    def health(self):
        return dict(tenant='alpha',epoch=0,window=[90,100],authority='advisory_only',
                    proposal='no_change',disposition='classified',corroborated=4,
                    features={f:dict(status='corroborated',value=0) for f in FEATURES},label='normal')
    def run_sample(self):
        return dict(revision='a'*40,run='run',planned=24,accepted=24,closed=True,
                    complete=True,independent_authority=False,deployment_authorized=False,
                    issued=90,deadline=120)
    def check(self,h): check_health(h,tenant='alpha',epoch=0,now=101)
    def check_fabric(self,r): check_run(r,revision='a'*40,run='run',planned=24,now=101)
    def test_nominal_and_model_not_authority(self):
        self.check(self.health());self.check(self.health()|{'label':'integrity'})
        self.check_fabric(self.run_sample())
    def test_health_scope_freshness(self):
        for change in ({'tenant':'beta'},{'epoch':1},{'epoch':False},{'window':[1,70]}, {'window':[100,102]}):
            with self.assertRaises(ValueError):self.check(self.health()|change)
    def test_uncertainty_and_nonzero_hold(self):
        for state,value in (('unknown',None),('conflict',None),('corroborated',1),('corroborated',False)):
            h=self.health();h['features']['integrity_errors']=dict(status=state,value=value)
            with self.assertRaises(ValueError):self.check(h)
        for change in ({'disposition':'abstain'},{'corroborated':3},{'proposal':'grant'},{'authority':'admin'}):
            with self.assertRaises(ValueError):self.check(self.health()|change)
    def test_fabric_fail_closed(self):
        for change in ({'accepted':23},{'planned':1,'accepted':1},{'closed':False},{'complete':False},
                       {'independent_authority':True},{'deployment_authorized':True},{'deadline':101},
                       {'issued':70},{'run':'wrong'},{'revision':'b'*40}):
            with self.assertRaises(ValueError):self.check_fabric(self.run_sample()|change)
