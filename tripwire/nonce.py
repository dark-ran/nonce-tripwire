"""System-program nonce handling: account layout decoding and transaction -> normalized events."""
import base64, struct
from .util import b58d, b58e, SYS, SQUADS
from . import squads

SYS_NAMES = {0: 'CreateAccount', 2: 'Transfer', 3: 'CreateAccountWithSeed', 4: 'AdvanceNonce', 5: 'WithdrawNonce',
             6: 'InitializeNonce', 7: 'AuthorizeNonce', 8: 'Allocate'}


def decode_nonce_account(data):
    """80-byte nonce account: version u32 | state u32 | authority 32 | durable blockhash 32 | lamports_per_signature u64."""
    if len(data) != 80: raise ValueError(f'nonce account must be 80 bytes, got {len(data)}')
    version, state = struct.unpack_from('<II', data, 0)
    return {'version': version, 'initialized': state == 1, 'authority': b58e(data[8:40]),
            'blockhash': b58e(data[40:72]), 'lamports_per_signature': struct.unpack_from('<Q', data, 72)[0]}


def decode_nonce_rpc(acc):
    return decode_nonce_account(base64.b64decode(acc['data'][0]))


def tx_instructions(tx):
    """Flatten a getTransaction(json) result: [(top_index, program, data_bytes, [account addrs])] incl. inner ixs."""
    m = tx['transaction']['message']
    keys = m['accountKeys'] + tx['meta'].get('loadedAddresses', {}).get('writable', []) + tx['meta'].get('loadedAddresses', {}).get('readonly', [])
    out = [(i, keys[x['programIdIndex']], b58d(x['data']), [keys[a] for a in x['accounts']]) for i, x in enumerate(m['instructions'])]
    for g in tx['meta'].get('innerInstructions') or []:
        out += [(g['index'], keys[x['programIdIndex']], b58d(x['data']), [keys[a] for a in x['accounts']]) for x in g['instructions']]
    return keys, out


def tx_events(tx, multisig=None, include_failed=False):
    """Normalized events of one transaction (failed transactions yield nothing: they changed no state).
    types: nonce_init | nonce_authorize | nonce_advance | nonce_withdraw | ms_create | ms_config | ms_proposal | squads_op"""
    if tx is None or not tx.get('meta') or (tx['meta'].get('err') and not include_failed): return []
    keys, ixs = tx_instructions(tx)
    nreq = tx['transaction']['message']['header']['numRequiredSignatures']
    base = {'ts': tx.get('blockTime') or 0, 'slot': tx['slot'], 'sig': tx['transaction']['signatures'][0], 'payer': keys[0], 'signers': keys[:nreq], 'failed': bool(tx['meta'].get('err'))}
    evs, ops = [], []
    for top, prog, d, acc in ixs:
        if prog == SYS and len(d) >= 4:
            k = struct.unpack_from('<I', d, 0)[0]
            if k == 6: evs.append({**base, 'type': 'nonce_init', 'nonce': acc[0], 'authority': b58e(d[4:36])})
            elif k == 7: evs.append({**base, 'type': 'nonce_authorize', 'nonce': acc[0], 'new_authority': b58e(d[4:36]), 'old_authority': acc[1]})
            elif k == 4: evs.append({**base, 'type': 'nonce_advance', 'nonce': acc[0], 'authority': acc[2], 'top': top})
            elif k == 5:
                i = keys.index(acc[0]); closed = tx['meta']['postBalances'][i] == 0
                evs.append({**base, 'type': 'nonce_withdraw', 'nonce': acc[0], 'authority': acc[4], 'closed': closed})
        elif prog == SQUADS:
            x = squads.decode_ix(d, acc)
            if not x: continue
            n, a, ac = x['name'], x['args'], x['accounts']
            ms = ac.get('multisig')
            if multisig and ms != multisig: continue  # other multisigs' instructions never warn (decode_failed included)
            if '_decode_error' in a:  # known Squads instruction whose arguments cannot be read: warn, never guess fields
                evs.append({**base, 'type': 'decode_failed', 'name': n, 'error': str(a['_decode_error'])[:120]}); ops.append(n); continue
            if n in ('multisigCreate', 'multisigCreateV2'):
                evs.append({**base, 'type': 'ms_create', 'multisig': ms, 'threshold': a['threshold'], 'time_lock': a.get('timeLock', 0),
                            'members': [m['key'] for m in a['members']], 'masks': {m['key']: m['permissions']['mask'] for m in a['members']}, 'config_authority': a.get('configAuthority') or squads.DEFAULT_KEY})
            elif n == 'configTransactionCreate':
                evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': True, 'actions': a['actions']})
            elif n == 'multisigSetTimeLock': evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': False, 'actions': [{'variant': 'SetTimeLock', 'newTimeLock': a['timeLock']}]})
            elif n == 'multisigChangeThreshold': evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': False, 'actions': [{'variant': 'ChangeThreshold', 'newThreshold': a['newThreshold']}]})
            elif n == 'multisigAddMember': evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': False, 'actions': [{'variant': 'AddMember', 'newMember': a['newMember']}]})
            elif n == 'multisigRemoveMember': evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': False, 'actions': [{'variant': 'RemoveMember', 'oldMember': a['oldMember']}]})
            elif n == 'multisigSetConfigAuthority': evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': False, 'actions': [{'variant': 'SetConfigAuthority', 'newConfigAuthority': a['configAuthority']}]})
            elif n == 'multisigAddSpendingLimit': evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': False, 'actions': [{'variant': 'AddSpendingLimit', **{k: a[k] for k in ('createKey', 'vaultIndex', 'mint', 'amount', 'period', 'members', 'destinations') if k in a}}]})
            elif n == 'multisigRemoveSpendingLimit': evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': False, 'actions': [{'variant': 'RemoveSpendingLimit', 'spendingLimit': ac.get('spendingLimit')}]})
            elif n == 'multisigSetRentCollector': evs.append({**base, 'type': 'ms_config', 'multisig': ms, 'proposed': False, 'actions': [{'variant': 'SetRentCollector', 'newRentCollector': a.get('rentCollector')}]})
            ops.append(n)  # U1: every known Squads instruction on this multisig counts (batch/spending-limit/buffer/cancel/reject ... not only create/approve/execute)
    if ops and not any(e['type'] == 'nonce_advance' for e in evs):
        evs.append({**base, 'type': 'squads_op', 'ops': ops})
    for e in evs:  # U1: a nonce advance sharing a transaction with Squads proposal/approve/execute
        if e['type'] == 'nonce_advance': e['squads_ops'] = ops
    return evs
