"""Squads instruction coverage: U1 counts every known Squads instruction on the watched multisig, spending-limit / rent-collector config events (C5-C7), decode_failed only for the watched multisig."""
import struct
import pytest
from tripwire import nonce
from tripwire.rules import Engine
from tripwire.util import b58e, SYS, SQUADS

M1, M2, M3 = ['M1' + '1' * 30, 'M2' + '1' * 30, 'M3' + '1' * 30]
def ev(t, ts=1, sig='s', **k): return {'type': t, 'ts': ts, 'sig': sig, 'slot': ts, **k}
def eng(threshold=3, time_lock=3600, **k): return Engine('MS', [M1, M2, M3], threshold, time_lock, 'x', **k)


def advance_with_squads_tx():
    """AdvanceNonce (nonce 'NONCE', authority M1) + one Squads instruction."""
    return {'slot': 1, 'blockTime': 5, 'meta': {'err': None, 'postBalances': [1] * 5},
            'transaction': {'signatures': ['SIG1'], 'message': {'header': {'numRequiredSignatures': 1}, 'accountKeys': [M1, 'NONCE', 'RECENT', SYS, SQUADS],
                'instructions': [{'programIdIndex': 3, 'data': b58e(struct.pack('<I', 4)), 'accounts': [1, 2, 0]}, {'programIdIndex': 4, 'data': b58e(bytes(8)), 'accounts': [0]}]}}}


def fake_decode(monkeypatch, name, args=None, ms='MS', **acc):
    monkeypatch.setattr(nonce.squads, 'decode_ix', lambda d, a: {'name': name, 'args': args or {}, 'accounts': {'multisig': ms, **acc}})


@pytest.mark.parametrize('name', ['batchExecuteTransaction', 'spendingLimitUse', 'vaultTransactionCreateFromBuffer', 'proposalCancelV2', 'proposalCancel', 'proposalReject', 'batchCreate'])
def test_u1_counts_every_squads_instruction_on_the_multisig(monkeypatch, name):
    fake_decode(monkeypatch, name)
    adv = [e for e in nonce.tx_events(advance_with_squads_tx(), 'MS') if e['type'] == 'nonce_advance'][0]
    assert adv['squads_ops'] == [name]
    e = eng(); e.feed(ev('nonce_state', nonce='NONCE', authority=M1, alive=True)); e.feed(adv)
    assert 'U1' in e.alerts[-1]['codes'] and e.level == 'CRITICAL'


def test_u1_ignores_squads_instruction_on_another_multisig(monkeypatch):
    fake_decode(monkeypatch, 'batchExecuteTransaction', ms='OTHER')
    adv = [e for e in nonce.tx_events(advance_with_squads_tx(), 'MS') if e['type'] == 'nonce_advance'][0]
    assert adv['squads_ops'] == []


def _cfg(action, time_lock=3600, past=False):
    e = eng(time_lock=time_lock); e.feed(ev('ms_config', multisig='MS', proposed=False, actions=[action], observe_only=past)); return e


ADD = {'variant': 'AddSpendingLimit', 'mint': 'MINT', 'amount': 5, 'members': [M1], 'destinations': []}
def test_add_spending_limit_warns_and_is_high_without_time_lock():
    assert (_cfg(ADD).level, _cfg(ADD).alerts[-1]['codes']) == ('WARN', ['C5'])
    assert (_cfg(ADD, time_lock=0).level, _cfg(ADD, time_lock=0).alerts[-1]['codes']) == ('HIGH', ['C5'])
    assert _cfg(ADD, time_lock=0, past=True).level == 'INFO'  # past events are reference only


def test_remove_spending_limit_and_rent_collector_are_warn_events():
    assert (_cfg({'variant': 'RemoveSpendingLimit', 'spendingLimit': 'SL'}).alerts[-1]['codes'], _cfg({'variant': 'RemoveSpendingLimit', 'spendingLimit': 'SL'}).level) == (['C6'], 'WARN')
    assert (_cfg({'variant': 'SetRentCollector', 'newRentCollector': 'RC'}).alerts[-1]['codes'], _cfg({'variant': 'SetRentCollector', 'newRentCollector': None}).level) == (['C7'], 'WARN')


def test_direct_instructions_become_config_events(monkeypatch):
    for name, args, acc, variant in (('multisigAddSpendingLimit', {'mint': 'MINT', 'amount': 1, 'members': [M1], 'destinations': [], 'createKey': 'K'}, {}, 'AddSpendingLimit'),
                                     ('multisigRemoveSpendingLimit', {'memo': None}, {'spendingLimit': 'SL'}, 'RemoveSpendingLimit'),
                                     ('multisigSetRentCollector', {'rentCollector': 'RC'}, {}, 'SetRentCollector')):
        fake_decode(monkeypatch, name, args, **acc)
        cfg = [x for x in nonce.tx_events(advance_with_squads_tx(), 'MS') if x['type'] == 'ms_config']
        assert [a['variant'] for x in cfg for a in x['actions']] == [variant]


def test_decode_failed_only_for_watched_multisig(monkeypatch):
    for ms, want in (('OTHER', []), ('MS', ['decode_failed'])):
        fake_decode(monkeypatch, 'configTransactionCreate', {'_decode_error': 'truncated'}, ms=ms)
        assert [x['type'] for x in nonce.tx_events(advance_with_squads_tx(), 'MS') if x['type'] == 'decode_failed'] == want


def test_duplicate_c3_same_sig_recorded_once():
    from tripwire.rules import Engine
    e = Engine('MS', members=['A'], threshold=1, time_lock=3600)
    ev = {'type': 'ms_config', 'ts': 1, 'sig': 'S1', 'observe_only': True, 'actions': [{'variant': 'RemoveMember', 'oldMember': 'X'}]}
    e.feed(ev); e.feed(dict(ev)); e.feed({**ev, 'sig': 'S2'})
    assert [c['sig'] for c in e.c_events] == ['S1', 'S2']
