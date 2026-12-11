"""Synthetic advisory benchmark; no real security incidents or automated deployment."""
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .telemetry import evaluate_classifier
from .shadow import evaluate
from .governance import ShadowController,evaluate_signed,authorize

def main():
    c={"id":"candidate-1","tenant":"alpha","rule":"hold_sensitive"}
    bad={"id":"candidate-2","tenant":"alpha","rule":"hold_all"}
    e,o=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    ctl=ShadowController(e.public_key().public_bytes_raw(),o.public_key().public_bytes_raw())
    r=evaluate_signed(c,"holdout",ctl.epoch,e);ctl.promote_shadow(r,authorize(r,ctl.epoch,o))
    r=evaluate_signed(c,"canary",ctl.epoch,e);ctl.canary(r,authorize(r,ctl.epoch,o))
    r=evaluate_signed(c,"regression",ctl.epoch,e);result=ctl.monitor(r)
    print(json.dumps(dict(scope="synthetic, advisory only",classifier=evaluate_classifier(),
        holdout=evaluate(c,"holdout"),overbroad=evaluate(bad,"holdout"),
        canary=evaluate(c,"canary"),regression=evaluate(c,"regression"),
        lifecycle=ctl.history,final_state=ctl.state,rollback=result),indent=2))
    if result!="rolled_back":raise SystemExit(1)
if __name__=="__main__":main()
