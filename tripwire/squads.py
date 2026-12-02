"""Squads v4 decoding driven by the official IDL (borsh): accounts, instruction args, config actions."""
import base64, hashlib, json, os, struct
from .util import b58d, b58e, SQUADS

IDL = json.load(open(os.path.join(os.path.dirname(__file__), "data", "squads_idl.json")))
TYPES = {t["name"]: t["type"] for t in IDL["types"]}
_snake = lambda n: ''.join('_' + c.lower() if c.isupper() else c for c in n)
IX = {hashlib.sha256(('global:' + _snake(i['name'])).encode()).digest()[:8]: i for i in IDL['instructions']}
ACC = {hashlib.sha256(('account:' + a['name']).encode()).digest()[:8]: a['name'] for a in IDL['accounts']}
ACC_TYPE = {a['name']: a['type'] for a in IDL['accounts']}
ERRORS = {e['code']: e['name'] for e in IDL['errors']}
DEFAULT_KEY = '1' * 32  # Pubkey::default => autonomous multisig
_INT = {'u8': 'B', 'u16': 'H', 'u32': 'I', 'u64': 'Q', 'i64': 'q', 'i8': 'b', 'i16': 'h', 'i32': 'i'}


def _need(b, p, n):
    if p + n > len(b): raise ValueError(f'truncated data: need {n} bytes at offset {p}, have {len(b)}')


def _read(t, b, p):
    if isinstance(t, str):
        if t in _INT:
            f = '<' + _INT[t]; n = struct.calcsize(f); _need(b, p, n)
            return struct.unpack_from(f, b, p)[0], p + n
        if t == 'bool': _need(b, p, 1); return bool(b[p]), p + 1
        if t == 'publicKey': _need(b, p, 32); return b58e(b[p:p + 32]), p + 32
        if t in ('string', 'bytes'):
            _need(b, p, 4); n = struct.unpack_from('<I', b, p)[0]; _need(b, p + 4, n); raw = b[p + 4:p + 4 + n]
            return (raw.decode('utf8', 'replace') if t == 'string' else raw.hex()), p + 4 + n
        raise ValueError(t)
    if 'option' in t:
        _need(b, p, 1)
        if b[p] == 0: return None, p + 1
        return _read(t['option'], b, p + 1)
    if 'vec' in t:
        _need(b, p, 4); n = struct.unpack_from('<I', b, p)[0]; p += 4; out = []
        if n > len(b) - p: raise ValueError(f'truncated data: vec of {n} elements, {len(b) - p} bytes left')  # every element is >= 1 byte
        for _ in range(n):
            v, p = _read(t['vec'], b, p); out.append(v)
        return out, p
    if 'array' in t:
        out = []
        if t['array'][1] > len(b) - p: raise ValueError(f"truncated data: array of {t['array'][1]} elements, {len(b) - p} bytes left")
        for _ in range(t['array'][1]):
            v, p = _read(t['array'][0], b, p); out.append(v)
        return out, p
    if 'defined' in t:
        d = TYPES[t['defined']]
        if d['kind'] == 'struct':
            o = {}
            for f in d['fields']:
                o[f['name']], p = _read(f['type'], b, p)
            return o, p
        _need(b, p, 1); v = b[p]; p += 1
        if v >= len(d['variants']): raise ValueError(f'unknown enum variant {v} of {t["defined"]}')
        var = d['variants'][v]; o = {'variant': var['name']}
        for i, f in enumerate(var.get('fields', [])):
            ft = f['type'] if isinstance(f, dict) and 'type' in f else f
            val, p = _read(ft, b, p)
            if isinstance(f, dict) and 'name' in f: o[f['name']] = val
            else: o[f'_{i}'] = val
        return o, p
    raise ValueError(t)


def _flat(accs):
    for a in accs:
        if 'accounts' in a: yield from _flat(a['accounts'])
        else: yield a['name']


def decode_ix(data, accounts):
    """Squads instruction -> {name, args, accounts{name:addr}}; None when not a known Squads v4 instruction."""
    ix = IX.get(bytes(data[:8]))
    if not ix: return None
    p, args = 8, {}
    try:
        for a in ix['args']:
            v, p = _read(a['type'], data, p)
            if isinstance(v, dict) and a['name'] == 'args': args.update(v)
            else: args[a['name']] = v
    except Exception as e:  # truncated / unknown layout: keep instruction name, flag it
        args['_decode_error'] = str(e)
    return {'name': ix['name'], 'args': args, 'accounts': dict(zip(_flat(ix['accounts']), accounts))}


def decode_multisig(data):
    """Decode a Squads v4 Multisig account (raw bytes)."""
    if ACC.get(bytes(data[:8])) != 'Multisig': raise ValueError('not a Squads Multisig account')
    v, _ = _read_acct('Multisig', data)
    v['members'] = [{'key': m['key'], 'mask': m['permissions']['mask']} for m in v['members']]
    v['autonomous'] = v['configAuthority'] == DEFAULT_KEY
    return v


def _read_acct(name, data):
    d = ACC_TYPE[name]; p = 8; o = {}
    for f in d['fields']:
        o[f['name']], p = _read(f['type'], data, p)
    return o, p


def multisig_from_rpc_account(acc):
    return decode_multisig(base64.b64decode(acc['data'][0]))


def action_summary(a):
    v = a['variant']
    if v == 'AddMember': return f"AddMember {a['newMember']['key']} perm={a['newMember']['permissions']['mask']}"
    if v == 'RemoveMember': return f"RemoveMember {a['oldMember']}"
    if v == 'ChangeThreshold': return f"ChangeThreshold {a['newThreshold']}"
    if v == 'SetTimeLock': return f"SetTimeLock {a['newTimeLock']}s"
    if v == 'SetRentCollector': return f"SetRentCollector {a.get('newRentCollector')}"
    return v


def diff_state(old, new):
    """Config actions implied by two Multisig snapshots (what a config execute changed)."""
    acts = []
    om, nm = {m['key'] for m in old['members']}, {m['key'] for m in new['members']}
    nmask = {m['key']: m.get('mask', 7) for m in new['members']}  # real permissions of the added member (not an assumed 7)
    for k in sorted(nm - om): acts.append({'variant': 'AddMember', 'newMember': {'key': k, 'permissions': {'mask': nmask[k]}}})
    for k in sorted(om - nm): acts.append({'variant': 'RemoveMember', 'oldMember': k})
    if new['threshold'] != old['threshold']: acts.append({'variant': 'ChangeThreshold', 'newThreshold': new['threshold']})
    if new['timeLock'] != old['timeLock']: acts.append({'variant': 'SetTimeLock', 'newTimeLock': new['timeLock']})
    if new['configAuthority'] != old['configAuthority']: acts.append({'variant': 'SetConfigAuthority', 'newConfigAuthority': new['configAuthority']})
    if 'rentCollector' in old and 'rentCollector' in new and new['rentCollector'] != old['rentCollector']: acts.append({'variant': 'SetRentCollector', 'newRentCollector': new['rentCollector']})
    return acts
