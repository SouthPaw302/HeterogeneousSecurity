"""Deterministic additional hold gate, never a source of authorization."""
FEATURES = ('auth_failures','integrity_errors','timeouts','key_pressure')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check_health(result, *, tenant, epoch, now):
    require(type(result) is dict and result.get('tenant') == tenant and
            type(result.get('epoch')) is int and result['epoch'] == epoch,
            'health_scope')
    w = result.get('window')
    require(type(w) is list and len(w) == 2 and all(type(v) is int for v in w)
            and 0 <= w[0] < w[1] <= now and now-w[1] <= 30, 'health_freshness')
    require(result.get('authority') == 'advisory_only' and
            result.get('proposal') == 'no_change' and
            result.get('disposition') == 'classified' and
            type(result.get('corroborated')) is int and result['corroborated'] == 4,
            'health_uncertain')
    features = result.get('features')
    require(type(features) is dict and set(features) == set(FEATURES), 'health_features')
    for row in features.values():
        require(type(row) is dict and row.get('status') == 'corroborated' and
                type(row.get('value')) is int and row['value'] == 0, 'health_hold')
    # Model label is deliberately irrelevant to permission. A nonzero or
    # uncertain deterministic signal is sufficient to hold this lab operation.


def check_run(snapshot, *, revision, run, planned, now):
    require(type(snapshot) is dict and snapshot.get('revision') == revision and
            snapshot.get('run') == run, 'run_scope')
    require(type(planned) is int and 0 < planned <= 64 and
            type(snapshot.get('planned')) is int and snapshot['planned'] == planned and
            type(snapshot.get('accepted')) is int and snapshot['accepted'] == planned,
            'run_denominator')
    require(snapshot.get('closed') is True and snapshot.get('complete') is True and
            snapshot.get('independent_authority') is False and
            snapshot.get('deployment_authorized') is False, 'run_not_qualified')
    issued, deadline = snapshot.get('issued'), snapshot.get('deadline')
    require(type(issued) is int and type(deadline) is int and
            0 <= issued <= now < deadline and now-issued <= 30, 'run_freshness')
