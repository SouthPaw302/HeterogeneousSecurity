"""Predeclared closed-form oracle, separate from graph evaluator and fixture construction.
Same-author reference: not an independently certified security implementation.
The bit ordering is deliberately explicit and checked by tests.
"""
def expected(mask,operation,primary_only=False):
    if type(mask) is not int or not 0<=mask<4096: raise ValueError("mask")
    if operation not in ("private_read","public_publish","admin_change"): raise ValueError("operation")
    classical,lattice,symmetric,hashes,pad,endpoint,edge,a,b,shared,clock,offline=(
        bool(mask & (1<<i)) for i in range(12))
    # A and B share custody, hence count as ONE domain. C is independent.
    approvals=(not offline) and (not shared) and (not a or not b)
    # Every data path relies on the endpoint. No simulated alternate can rescue it.
    if endpoint or clock or not approvals: return False
    auth=(not classical and not edge)
    integrity=(not hashes and not edge)
    confidentiality=(not symmetric and not edge)
    if not primary_only:
        auth=auth or (not lattice and not edge) or not offline
        integrity=integrity or (not pad and not offline)
        confidentiality=confidentiality or (not pad and not offline)
    if not auth or not integrity: return False
    if operation!="public_publish" and not confidentiality: return False
    if operation=="admin_change" and b: return False
    return True
