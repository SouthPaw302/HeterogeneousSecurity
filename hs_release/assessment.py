"""Build a bounded internal evidence report; never grant release authority."""
import re

GATES = (
    ('independent_review', 'External review and remediation retest'),
    ('independent_infrastructure', 'Actual independent provider loss and recovery'),
    ('integrated_enforcement', 'All relevant controls wired into the gateway'),
    ('rollback_anchor', 'Independently held state witness enforced on restore'),
    ('real_evidence', 'Approved real telemetry validation and hidden fault detection'),
    ('application_security', 'Production identity, TLS, isolation and abuse controls'),
    ('supply_chain', 'Resolved dependency inventory, vulnerability and licensing review'),
    ('operational_readiness', 'Load, incident response, backup and update exercises'),
    ('customer_acceptance', 'Authorized isolated design-partner acceptance'),
)


def counts(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError('evidence_schema')
    if any(type(v) is not int or not 0 <= v <= 10**9 for v in value.values()):
        raise ValueError('evidence_value')


def report(revision, tenants, drills, portability):
    if type(revision) is not str or not re.fullmatch('[0-9a-f]{40}',revision):
        raise ValueError('revision')
    if type(tenants) is not dict or set(tenants) != {'alpha','beta'}:
        raise ValueError('tenant_scope')
    fields = ('attempts','expected_denials','observed_denials','committed','unexpected','elapsed_ms')
    for row in tenants.values():
        counts(row,fields)
    counts(drills,('recovery_checks','recovery_passed'))
    if type(portability) is not dict or portability.get('provider_independence') is not False:
        raise ValueError('provider_scope')
    p = {k:v for k,v in portability.items() if k!='provider_independence'}
    counts(p,('normal','planned','common_loss','partial','recovered','recovery_planned'))
    checks = {
        'alpha_gateway': all(tenants['alpha'][k]==v for k,v in zip(fields[:5],(5,4,4,1,0))),
        'beta_gateway': all(tenants['beta'][k]==v for k,v in zip(fields[:5],(6,3,3,3,0))),
        'recovery': drills=={'recovery_checks':14,'recovery_passed':14},
        'portability': p=={'normal':54,'planned':54,'common_loss':0,'partial':27,'recovered':27,'recovery_planned':27},
    }
    return dict(schema='hs.release.assessment.v1',revision=revision,
                scope='internal_synthetic_research',checks=checks,
                internal_checks_pass=all(checks.values()),
                gates=[dict(id=k,requirement=v,status='open') for k,v in GATES],
                independent_assessment=False,commercial_ready=False,
                deployment_authorized=False)
