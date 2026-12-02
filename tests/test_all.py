import base64, hashlib, json, os, struct
import pytest
from tripwire import backtest, nonce, squads
from tripwire.rules import Engine
from tripwire.util import b58d, b58e

FIX = backtest.FIX
M1, M2, M3, X = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30, 'X' + '1' * 31]


def raw(name): return json.load(open(os.path.join(FIX, name)))['result']


# ---- nonce layout (verified against the real on-chain account bytes) ----
def test_nonce_layout_real_account():
    d = nonce.decode_nonce_rpc(raw('acct_nonce_7s7s.json')['value'])
    assert d == {'version': 1, 'initialized': True, 'authority': '39JyWrdbVdRqjzw9yyEjxNtTbTKcTPLdtdCgbz7C7Aq8',
                 'blockhash': '8B2KrCebm8MuxoRBrBigBBAZQeJvKzc3vFJWAGZsp9dw', 'lamports_per_signature': 5000}
    assert nonce.decode_nonce_rpc(raw('acct_nonce_EmYE.json')['value'])['authority'] == '6UJbu9ut5VAsFYQFgPEa5xPfoyF5bB5oi4EknFPvu924'


def test_nonce_layout_rejects_wrong_size():
    with pytest.raises(ValueError): nonce.decode_nonce_account(b'\0' * 79)


def test_initialize_nonce_authority_is_in_instruction_data_not_accounts():
    tx = json.load(open(os.path.join(FIX, 'tx_LJuBqS.json')))['result']
    ev = [e for e in nonce.tx_events(tx) if e['type'] == 'nonce_init'][0]
    assert ev['authority'] == '39JyWrdbVdRqjzw9yyEjxNtTbTKcTPLdtdCgbz7C7Aq8'
    assert ev['payer'] == 'FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF' and ev['authority'] not in ev['signers']


# ---- Squads decoding ----
def test_multisig_account_decode():
    m = squads.multisig_from_rpc_account(raw('acct_multisig.json')['value'])
    assert (m['threshold'], m['timeLock'], m['transactionIndex'], len(m['members'])) == (2, 0, 9, 5)
    assert m['configAuthority'] == 'A1eC8n2tQBHPodn8sZHsc5XWciunZy9B1VgmcHgK1xhP' and not m['autonomous']
    assert all(x['mask'] == 7 for x in m['members'])


def test_create_v2_and_config_proposal_from_real_txs():
    ev = nonce.tx_events(json.load(open(os.path.join(FIX, 'tx_3aKRMv.json')))['result'])[0]
    assert ev['type'] == 'ms_create' and ev['threshold'] == 2 and ev['time_lock'] == 0 and len(ev['members']) == 5
    ev = nonce.tx_events(json.load(open(os.path.join(FIX, 'tx_4U4BaA.json')))['result'], include_failed=True)[0]
    assert ev['failed'] and ev['actions'][0] == {'variant': 'RemoveMember', 'oldMember': '39JyWrdbVdRqjzw9yyEjxNtTbTKcTPLdtdCgbz7C7Aq8'}


def _ix(name, body, n_acc=4):
    disc = hashlib.sha256(('global:' + squads._snake(name)).encode()).digest()[:8]
    return squads.decode_ix(disc + body, ['a%d' % i for i in range(n_acc)])


def test_config_authority_direct_commands():
    assert _ix('multisigSetTimeLock', struct.pack('<I', 0) + b'\x00')['args']['timeLock'] == 0
    assert _ix('multisigChangeThreshold', struct.pack('<H', 1) + b'\x00')['args']['newThreshold'] == 1
    assert _ix('multisigRemoveMember', bytes(32) + b'\x00')['args']['oldMember'] == '1' * 32
    add = _ix('multisigAddMember', bytes(32) + bytes([7]) + b'\x00')
    assert add['args']['newMember']['permissions']['mask'] == 7
    assert _ix('multisigSetConfigAuthority', bytes(32) + b'\x00')['args']['configAuthority'] == '1' * 32


def test_direct_command_becomes_config_event():
    # end to end: instruction bytes -> normalized ms_config event (SetTimeLock 0 by config authority)
    from tripwire import nonce as nn
    disc = hashlib.sha256(b'global:multisig_set_time_lock').digest()[:8]
    data = disc + struct.pack('<I', 0) + b'\x00'
    keys = ['K0', 'MS', 'CA', 'RP', 'SY', squads.SQUADS]
    tx = {'blockTime': 5, 'slot': 5, 'transaction': {'signatures': ['sig'], 'message': {'header': {'numRequiredSignatures': 1}, 'accountKeys': keys,
          'instructions': [{'programIdIndex': 5, 'accounts': [1, 2, 3, 4], 'data': b58e(data)}]}}, 'meta': {'err': None, 'innerInstructions': [], 'postBalances': []}}
    e = nn.tx_events(tx)[0]
    assert e['type'] == 'ms_config' and e['multisig'] == 'MS' and e['actions'] == [{'variant': 'SetTimeLock', 'newTimeLock': 0}]


# ---- rules ----
def ev(t, ts=1, sig='s', **k): return {'type': t, 'ts': ts, 'sig': sig, 'slot': ts, **k}
def nstate(n, auth, payer=None, ts=1): return ev('nonce_state', ts, nonce=n, authority=auth, alive=True, payer=payer, signers=[payer] if payer else [])
def eng(threshold=3, time_lock=3600, masks=None, **k): return Engine('MS', [M1, M2, M3], threshold, time_lock, 'x', masks=masks, **k)


def test_n1_alone_is_warn():
    e = eng(); e.feed(nstate('n1', M1, 'P1'))
    assert e.level == 'WARN' and e.alerts[-1]['level'] == 'WARN' and e.quorum()[:2] == (1, 2)


def test_no_member_nonce_no_alert():
    e = eng(); assert e.feed(nstate('n1', X, 'P1')) == [] and e.level == 'OK'


def test_n2_member_paid_is_high():
    e = eng(); e.feed(nstate('n1', X, M2)); assert e.level == 'HIGH' and 'N2' in e.alerts[-1]['codes']


def test_quorum_r1_high_r0_critical_and_vote_bit():
    e = eng(threshold=2); e.feed(nstate('n1', M1, 'P1')); assert e.level == 'HIGH' and e.quorum()[:2] == (1, 1)
    e.feed(nstate('n2', M2, 'P2')); assert e.level == 'CRITICAL' and e.quorum()[:2] == (2, 0) and e.min_removals() == 1
    e = eng(threshold=2, masks={M1: 1, M2: 7, M3: 7})  # M1 cannot vote -> does not count in k
    e.feed(nstate('n1', M1, 'P1')); e.feed(nstate('n2', M2, 'P2')); assert e.quorum()[:2] == (1, 1) and e.level == 'HIGH'


def test_f1_same_funder_two_members_is_critical():
    e = eng(); e.feed(nstate('n1', M1, 'F')); e.feed(nstate('n2', M2, 'F'))
    assert e.level == 'CRITICAL' and 'F1' in e.alerts[-1]['codes']
    e = eng(threshold=4); e.feed(nstate('n1', M1, 'F')); e.feed(nstate('n2', M2, 'G')); assert e.level == 'WARN'


def test_time_lock_zero_is_state_and_lifts_warn_to_high():
    e = eng(time_lock=0); e.feed(nstate('n1', M1, 'P1')); assert e.level == 'HIGH' and 'time_lock=0' in e.alerts[-1]['messages'][-1]
    e = eng(time_lock=0); assert e.level == 'OK'  # state alone, no member nonce: nothing


def test_a2_without_creation_event_uses_signing_authority():
    e = eng(); e.feed(ev('nonce_authorize', 2, 's2', nonce='n1', new_authority=X, old_authority=M1))  # nonce created by an outside payer: not in the member's history
    assert e.level == 'HIGH' and 'A2' in e.alerts[-1]['codes']
    e = eng(); e.feed(ev('nonce_authorize', 2, 's2', nonce='n1', new_authority=X, old_authority=X)); assert e.level == 'OK'  # non-member handing it on: no A2


def test_a2_authority_handed_to_non_member():
    e = eng(); e.feed(ev('nonce_init', nonce='n1', authority=M1, payer='P1', signers=['P1'])); e.feed(ev('nonce_authorize', 2, 's2', nonce='n1', new_authority=X, old_authority=M1))
    assert e.level == 'HIGH' and 'A2' in e.alerts[-1]['codes']


def test_whitelist_is_info_and_excluded_from_quorum_but_weak_state_warns():
    e = eng(threshold=1, whitelist={'n1'}); e.feed(nstate('n1', M1, 'P1'))
    assert e.level == 'INFO' and e.quorum()[:2] == (0, 1)
    e = eng(threshold=1, time_lock=0, whitelist={'n1'}); e.feed(nstate('n1', M1, 'P1')); assert e.level == 'WARN'


def test_config_events_warn_and_failed_tx_ignored():
    e = eng(); e.feed(ev('ms_config', actions=[{'variant': 'SetTimeLock', 'newTimeLock': 0}])); assert e.level == 'WARN' and e.time_lock == 0
    e = eng(); assert e.feed(ev('ms_config', failed=True, actions=[{'variant': 'SetTimeLock', 'newTimeLock': 0}])) == [] and e.time_lock == 3600


def test_member_replacement_clears_posture():
    e = eng(threshold=2); e.feed(nstate('n1', M1, 'P1')); assert e.level == 'HIGH'
    e.feed(ev('ms_config', 3, 's3', actions=[{'variant': 'RemoveMember', 'oldMember': M1}])); assert e.member_nonces() == []


# ---- Drift replay: values produced by the frozen data ----
@pytest.fixture(scope='module')
def drift(): return backtest.run()[0]


def test_drift_alert_sequence(drift):
    a = drift['alerts']
    assert [(x['level'], x['ts']) for x in a[:2]] == [('HIGH', 1774457911), ('CRITICAL', 1774924549)]  # 03-25 16:58:31, 03-31 02:35:49 UTC
    assert 'F1' in a[1]['codes'] and drift['quorum'] == {'k': 2, 'r': 0}
    assert not any(x['ts'] < 1774457911 for x in a)  # 03-24: no watched multisig yet -> no alert
    assert any(r.get('post_hoc') for r in drift['timeline'])


def test_drift_lead_times_and_index(drift):
    m = drift['meta']
    assert m['first_u1']['ts'] == 1775059518  # 04-01 16:05:18 UTC
    assert m['first_high_lead_seconds'] == 6 * 86400 + 23 * 3600 + 6 * 60 + 47
    assert m['first_critical_lead_seconds'] == 86400 + 13 * 3600 + 29 * 60 + 29
    assert m['attack_proposal']['transaction_index'] == 7 and m['attack_proposal']['previous_index'] == 6 and m['index_check']['consistent']
    assert drift['min_removals'] == 1


def test_drift_failed_config_attempts_explained(drift):
    f = [r for r in drift['timeline'] if r['kind'] == 'failed_tx']
    assert len(f) == 4 and all('NotSupportedForControlled' in r['label'] for r in f)


def test_drift_remediation_uses_direct_commands_for_controlled_multisig(drift):
    r = [x for x in drift['remediation'] if x['kind'] == 'replace_member']
    assert r and all('multisigRemoveMember' in x['call']['fn'] for x in r)


# ---- remediation branch (controlled vs autonomous) and whitelist rules ----
from tripwire import remediation


def _nonces(*pairs): return [{'nonce': n, 'authority': a, 'alive': True} for n, a in pairs]


def test_remediation_autonomous_uses_config_proposal():
    st = {'members': [M1, M2, M3], 'config_authority': '1' * 32, 'time_lock': 0}
    d = remediation.drafts(st, _nonces(('n1', M1)))
    r = [x for x in d if x['kind'] == 'replace_member'][0]; t = [x for x in d if x['kind'] == 'restore_time_lock'][0]
    assert r['call']['fn'].endswith('configTransactionCreate') and r['call']['params']['actions'][0]['__kind'] == 'RemoveMember'
    assert t['call']['fn'].endswith('configTransactionCreate')
    assert 'configAuthority' not in r['call']['params']
    assert remediation.drafts({**st, 'config_authority': None}, _nonces(('n1', M1)))[0]['call']['fn'].endswith('configTransactionCreate')


def test_remediation_controlled_uses_direct_commands_with_config_authority():
    st = {'members': [M1, M2, M3], 'config_authority': X, 'time_lock': 0}
    d = remediation.drafts(st, _nonces(('n1', M1)))
    r = [x for x in d if x['kind'] == 'replace_member'][0]; t = [x for x in d if x['kind'] == 'restore_time_lock'][0]
    assert 'multisigRemoveMember' in r['call']['fn'] and r['call']['params']['configAuthority'] == X and r['call']['params']['oldMember'] == M1
    assert t['call']['fn'].endswith('multisigSetTimeLock') and t['call']['params']['configAuthority'] == X
    assert not any('configTransactionCreate' in x['call']['fn'] for x in d)


def test_remediation_holder_filter_and_whitelist_flag():
    st = {'members': [M1, M2, M3], 'config_authority': '1' * 32, 'time_lock': 60}
    d = remediation.drafts(st, _nonces(('n1', M1), ('n2', X), ('n3', M2)), whitelist={'n1'})
    rep = {x['target']: x for x in d if x['kind'] == 'replace_member'}
    assert set(rep) == {M1, M2} and rep[M1]['whitelisted'] and not rep[M2]['whitelisted']  # non-member authority X gets no member replacement
    assert not any(x['kind'] == 'restore_time_lock' for x in d)  # time_lock > 0
    assert remediation.drafts(st, [{'nonce': 'n9', 'authority': M1, 'alive': False}]) == []  # closed nonce: nothing to replace


def test_whitelist_does_not_hide_second_unlisted_nonce_and_f1_excludes_it():
    e = eng(threshold=2, whitelist={'n1'}); e.feed(nstate('n1', M1, 'F')); e.feed(nstate('n2', M2, 'F'))
    assert e.quorum()[:2] == (1, 1) and e.level == 'HIGH' and 'F1' not in e.alerts[-1]['codes']  # whitelisted n1 excluded from k and from F1
    e.feed(nstate('n3', M3, 'F')); assert e.level == 'CRITICAL' and e.quorum()[0] == 2  # unlisted nonces still count


# ---- S1: self-created nonce (false-positive reduction) ----
def self_n(n, m, extra_signers=(), ts=1):
    return ev('nonce_state', ts, nonce=n, authority=m, alive=True, payer=m, signers=[m, n, *extra_signers], init_authority=m)


def test_s1_self_created_nonce_is_warn_even_with_time_lock_zero_and_r1():
    e = eng(threshold=2, time_lock=0); e.feed(self_n('n1', M1))  # old rules: N1+N2+r=1+time_lock 0 -> HIGH
    assert e.level == 'WARN' and e.alerts[-1]['codes'] == ['S1'] and e.quorum()[:2] == (1, 1)  # still counted in k (see README), only the level is capped


def test_s1_threshold_many_self_holders_is_high_not_critical_hidden():
    e = eng(threshold=2, time_lock=0); e.feed(self_n('n1', M1)); e.feed(self_n('n2', M2))
    assert e.level == 'HIGH' and e.quorum()[:2] == (2, 0)


def test_s1_combined_with_outside_funded_member_nonce_is_original_level():
    e = eng(threshold=2, time_lock=0); e.feed(self_n('n1', M1)); assert e.level == 'WARN'
    e.feed(nstate('n2', M2, 'OUTSIDE'))  # outside funder for another member: k=2, r=0
    assert e.level == 'CRITICAL'
    e = eng(threshold=3, time_lock=0); e.feed(self_n('n1', M1)); e.feed(nstate('n2', M2, 'OUTSIDE')); assert e.level == 'HIGH' and e.quorum()[:2] == (2, 1)


def test_s1_not_self_when_co_signed_transferred_or_unknown_creation():
    e = eng(threshold=3); e.feed(self_n('n1', M1, extra_signers=[M2])); assert 'N2' in e.alerts[-1]['codes'] and e.level == 'HIGH'  # another member co-signed
    e = eng(threshold=3); e.feed(ev('nonce_init', nonce='n1', authority=M1, payer=M1, signers=[M1, 'n1'])); e.feed(ev('nonce_authorize', 2, 's2', nonce='n1', new_authority=M2, old_authority=M1))
    assert not e.self_created(e.nonces['n1']) and e.level in ('HIGH', 'WARN')  # authority moved M1 -> M2: no longer self-created
    e = eng(threshold=3); e.feed(nstate('n1', M1, None)); assert not e.self_created(e.nonces['n1'])  # creation tx unknown


def test_s1_authority_handed_to_non_member_is_a2_high_and_u1_critical():
    e = eng(); e.feed(ev('nonce_init', nonce='n1', authority=M1, payer=M1, signers=[M1, 'n1'])); e.feed(ev('nonce_authorize', 2, 's2', nonce='n1', new_authority=X, old_authority=M1))
    assert e.level == 'HIGH' and 'A2' in e.alerts[-1]['codes']
    e = eng(); e.feed(self_n('n1', M1)); assert e.level == 'WARN'
    e.feed(ev('nonce_advance', 3, 's3', nonce='n1', authority=M1, squads_ops=['vaultTransactionCreate'])); assert e.level == 'CRITICAL' and 'U1' in e.alerts[-1]['codes']


def test_whitelisted_self_created_nonce_is_not_counted_in_k():
    e = eng(threshold=2, whitelist={'n1'}); e.feed(self_n('n1', M1)); e.feed(self_n('n2', M2))
    assert e.quorum()[:2] == (1, 1) and e.min_removals() == 0 and e.level == 'WARN'  # n1 (whitelisted) -> INFO, n2 -> S1 WARN


def test_whitelist_reaches_engine_via_scan_engine_from():
    from tripwire import scan
    ms = {'members': [{'key': M1, 'mask': 7}, {'key': M2, 'mask': 7}], 'threshold': 2, 'timeLock': 0, 'configAuthority': '1' * 32}
    e = scan.engine_from(ms, 'MS', whitelist={'n1'}); e.feed(nstate('n1', M1, 'P')); assert e.quorum()[:2] == (0, 2)


# ---- Approved/Active proposals: listing and cancel drafts ----
def prop_acct(ms, idx, variant, ts, approved=(), cancelled=()):
    keys = lambda l: struct.pack('<I', len(l)) + b''.join(b58d(k) for k in l)
    return base64.b64encode(hashlib.sha256(b'account:Proposal').digest()[:8] + b58d(ms) + struct.pack('<Q', idx) + bytes([variant]) + (struct.pack('<q', ts) if variant != 4 else b'') + b'\x01' + keys(approved) + keys([]) + keys(cancelled)).decode()


def test_scan_proposals_decodes_active_and_approved_via_status_filter():
    from tripwire import scan
    ms = b58e(bytes(range(32))); m = b58e(bytes([9] * 32)); seen = []
    class R:
        def call(self, method, params):
            f = params[1]['filters']; seen.append(f[2]['memcmp']['bytes']); v = 1 if f[2]['memcmp']['bytes'] == b58e(bytes([1])) else 3
            return [{'pubkey': 'PP%d' % v, 'account': {'data': [prop_acct(ms, 7 - v, v, 1000 + v, [m]), 'base64']}}]
    out = scan.proposals(R(), ms)
    assert seen == ['2', '4'] and [(p['transaction_index'], p['status'], p['timestamp'], p['approved']) for p in out] == [(4, 'Approved', 1003, [m]), (6, 'Active', 1001, [m])]


def test_cancel_draft_time_lock_zero_says_no_window():
    P = {'proposal': 'PP', 'transaction_index': 5, 'status': 'Approved', 'timestamp': 1000, 'approved': [M1, M2], 'cancelled': []}
    d = remediation.cancel_drafts({'threshold': 2, 'time_lock': 0}, [P], 'MS', now=1001)
    assert d[0]['kind'] == 'cancel_approved_proposal' and d[0]['effective_window'] is False and '실행을 막을 시간이 없습니다' in d[0]['explanation_ko'] and 'no window' in d[0]['explanation_en']


def test_cancel_draft_in_window_and_after_window_and_active():
    P = {'proposal': 'PP', 'transaction_index': 5, 'status': 'Approved', 'timestamp': 1000, 'approved': [M1, M2], 'cancelled': []}
    st = {'threshold': 2, 'time_lock': 60}
    d = remediation.cancel_drafts(st, [P], 'MS', now=1010)[0]
    assert d['effective_window'] and d['seconds_left'] == 50 and d['call']['fn'].endswith('proposalCancel') and d['call']['params']['transactionIndex'] == 5 and '50초' in d['explanation_ko']
    d = remediation.cancel_drafts(st, [P], 'MS', now=1100)[0]
    assert d['effective_window'] and d['seconds_left'] == 0 and '이미 지났습니다' in d['explanation_ko']
    a = remediation.cancel_drafts(st, [{**P, 'status': 'Active', 'transaction_index': 6}], 'MS', now=1010)[0]
    assert a['call'] is None and a['kind'] == 'active_proposal'


def test_report_includes_proposals_and_cancel_draft_only_when_posture_alert():
    from tripwire import report
    e = eng(threshold=2, time_lock=60); e.feed(nstate('n1', M1, 'F')); e.proposals = [{'proposal': 'PP', 'transaction_index': 5, 'status': 'Approved', 'timestamp': 1, 'approved': [M1], 'cancelled': []}]
    r = report.build(e); assert r['proposals'] and any(x['kind'] == 'cancel_approved_proposal' for x in r['remediation']) and r['nonces'][0]['self_created'] is False
    e = eng(); e.proposals = r['proposals']; assert report.build(e)['remediation'] == []


def test_remediation_replace_member_severity_warn_for_self_created_only():
    st = {'members': [M1, M2], 'config_authority': '1' * 32, 'time_lock': 60}
    ns = lambda sc: [{'nonce': 'n1', 'authority': M1, 'alive': True, 'self_created': sc}]
    assert remediation.drafts(st, ns(True))[0]['severity'] == 'WARN' and remediation.drafts(st, ns(False))[0]['severity'] == 'CRITICAL'


# ---- compare dashboard data, webhook delivery, telegram env, tx-version skip, independent FP sample ----
def test_compare_excerpts_are_verbatim_lines_of_the_tool_outputs():
    import sys; sys.path.insert(0, os.path.join(os.path.dirname(FIX), '..', 'dashboard') if False else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'dashboard'))
    import build_compare
    d = build_compare.build()
    assert [t['id'] for t in d['tools']] == ['nonceguard', 'overwatch', 'custosnox', 'tripwire']
    for t in d['tools']:
        assert t['excerpts'] and t['run'] and t['condition']
        for e in t['excerpts']:
            src = open(os.path.join(build_compare.OUT, os.path.basename(e['source'])), encoding='utf-8').read().split('\n')
            assert '\n'.join(src[e['line'] - 1:e['line'] - 1 + e['text'].count('\n') + 1]) == e['text']
    assert all(set(r['cells']) == {t['id'] for t in d['tools']} and all(c['status'] in ('yes', 'no', 'partial', 'unknown') for c in r['cells'].values()) for r in d['rows'])


def test_webhook_is_posted_and_received_locally():
    import subprocess, sys, tempfile, threading, time, urllib.request
    from tripwire import watch
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.makedirs(os.path.join(here, '.cache'), exist_ok=True)
    out = os.path.join(here, '.cache', 'test_webhook.jsonl'); open(out, 'w').close()
    if True:
        p = subprocess.Popen([sys.executable, os.path.join(here, 'devnet', 'webhook_receiver.py'), '--port', '18799', '--out', out, '--max', '1', '--timeout', '20'])
        try:
            for _ in range(50):
                try: urllib.request.urlopen('http://127.0.0.1:18799/', timeout=0.2)
                except urllib.error.HTTPError: break  # server answered (501 for GET)
                except Exception: time.sleep(0.1)
            watch.send_webhook('http://127.0.0.1:18799/alert', {'level': 'HIGH', 'codes': ['N1']})
            p.wait(timeout=10)
        finally:
            if p.poll() is None: p.kill()
        rec = json.loads(open(out).read().strip()); os.remove(out)
        assert rec['body'] == {'level': 'HIGH', 'codes': ['N1']} and rec['received_ms'] > 0 and rec['user_agent'] == 'nonce-tripwire'


def test_webhook_formats_slack_discord_json_posted_to_local_receiver():
    import subprocess, sys, time, urllib.request, urllib.error
    from tripwire import watch
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.makedirs(os.path.join(here, '.cache'), exist_ok=True)
    alert = {'ts': 1774315326, 'level': 'HIGH', 'codes': ['N1', 'P'], 'messages': ['nonce X has member Y as authority']}
    for port, fmt, key in ((18801, 'slack', 'text'), (18802, 'discord', 'content'), (18803, 'json', 'codes')):
        out = os.path.join(here, '.cache', f'test_webhook_{fmt}.jsonl'); open(out, 'w').close()
        p = subprocess.Popen([sys.executable, os.path.join(here, 'devnet', 'webhook_receiver.py'), '--port', str(port), '--out', out, '--max', '1', '--timeout', '20'])
        try:
            for _ in range(50):
                try: urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=0.2)
                except urllib.error.HTTPError: break
                except Exception: time.sleep(0.1)
            watch.emit(alert, 'MS1', webhook=f'http://127.0.0.1:{port}/alert', webhook_format=fmt)
            p.wait(timeout=10)
        finally:
            if p.poll() is None: p.kill()
        body = json.loads(open(out).read().strip())['body']; os.remove(out)
        if fmt == 'json': assert body['multisig'] == 'MS1' and body['codes'] == ['N1', 'P']
        else: assert list(body) == [key] and '[HIGH]' in body[key] and 'MS1' in body[key] and 'N1,P' in body[key]
    assert len(watch.webhook_body('discord', {}, 'x' * 5000)['content']) == 2000


def test_telegram_needs_token_and_chat_and_accepts_tripwire_names(monkeypatch):
    from tripwire import watch
    for k in ('TRIPWIRE_TG_TOKEN', 'TRIPWIRE_TG_CHAT', 'TELEGRAM_BOT_TOKEN', 'TELEGRAM_CHAT_ID'): monkeypatch.delenv(k, raising=False)
    assert watch.send_telegram('x') is False
    monkeypatch.setenv('TRIPWIRE_TG_TOKEN', 't')
    assert watch.send_telegram('x') is False  # chat missing
    calls = []
    monkeypatch.setenv('TRIPWIRE_TG_CHAT', 'c'); monkeypatch.setattr(watch.urllib.request, 'urlopen', lambda req, timeout=0: calls.append(req.full_url) or type('R', (), {'read': lambda s: b''})())
    assert watch.send_telegram('x') is True and calls == ['https://api.telegram.org/bott/sendMessage']


def test_rpc_tx_skips_unsupported_transaction_version():
    from tripwire.rpc import RPC, RPCError
    r = RPC.__new__(RPC)
    def boom(*a, **k): raise RPCError("fatal:{'code': -32015, 'message': 'Transaction version (1) is not supported by the requesting client.'}")
    r.call = boom
    assert r.tx('sig') is None
    r.call = lambda *a, **k: (_ for _ in ()).throw(RPCError('other'))
    with pytest.raises(RPCError): r.tx('sig')


def test_independent_sample_excludes_prior_addresses():
    import sys; sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'eval'))
    import fp_sample
    prior = fp_sample.prior_addresses()
    assert len(prior) >= 297 and '6mEY2i82Axh16G3T8WzcbXiAjpipp5WT5QqWdHs6SHiw' in prior
    if os.path.exists(fp_sample.IRUNS):
        got = {r['multisig'] for r in map(json.loads, open(fp_sample.IRUNS)) if 'multisig' in r}
        assert got and not (got & prior)


def test_telegram_text_is_readable_summary_with_details():
    from tripwire import watch
    a = {'level': 'HIGH', 'posture': 'HIGH', 'codes': ['N1', 'P'], 'messages': ['nonce X has member Y as authority'], 'k': 2, 'r': 1, 'threshold': 3}
    t = watch.telegram_text(a, 'ABCD1234567890WXYZ')
    first = t.splitlines()[0]
    assert first.startswith('[HIGH] 멀티시그 ABCD…WXYZ') and 'ABCD1234567890WXYZ' not in t
    assert 'k=2, r=1 (threshold 3)' in t and '- N1:' in t and '- P:' in t and '서명하지 말 것' in t and 'nonce X has member' in t


def test_engine_alert_carries_k_r_for_telegram():
    e = eng(threshold=2); e.feed(nstate('n1', M1, None))
    a = e.alerts[-1]; assert a['k'] == 1 and a['r'] == 1 and a['threshold'] == 2


def test_scenario_table_matches_results_and_readme():
    import re
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rows = json.load(open(os.path.join(here, 'eval', 'scenarios.json')))
    assert all(r['ok'] == (r['expect'] == r['actual']) for r in rows)
    n = sum(r['ok'] for r in rows)
    assert f'일치 {n} / {len(rows)}.' in open(os.path.join(here, 'eval', 'scenarios.md'), encoding='utf-8').read()
    assert f'{n}/{len(rows)} 일치' in open(os.path.join(here, 'README.md'), encoding='utf-8').read()  # README must quote the real count
