"""Rule engine (design v2). Feed events in time order; get alerts.

Levels: INFO < WARN < HIGH < CRITICAL
Signals
  N1  nonce account whose authority is a multisig member (alone: WARN; anyone can name any key as authority -> spam risk)
  N2  a member signed / paid the nonce-creation transaction                         -> HIGH
  F1  one fee payer/funder created nonces for >= 2 different members               -> CRITICAL
  A2  authority of a member-held nonce was handed to a non-member (AuthorizeNonce) -> HIGH (also for whitelisted nonces)
  C1  time_lock lowered, C2 threshold lowered, C3 member added/removed, C4 config_authority changed -> WARN (events)
  C5  spending limit added (HIGH when time_lock == 0), C6 spending limit removed, C7 rent_collector changed -> WARN (events; also inside the --days window of a scan: they have no before-value to compare)
  C5  (state) a spending-limit account that already exists (read by getProgramAccounts) -> INFO only (a normal Squads feature); only a limit ADDED inside the --days window (event above) alerts
  S1  self-created nonce: creation tx paid by the authority member, no other signer (besides the nonce key), authority never transferred -> WARN
      (replaces N1+N2 for that nonce; S1 alone never lifts posture above WARN, except r <= 0 -> HIGH; any F1/A2/U1/N2 or an outside-created member nonce -> normal rules)
  U1  member nonce advanced in the same tx as Squads proposal/approve/execute        -> CRITICAL (post-hoc)
Quorum: k = members with Vote permission (mask bit 2) that hold a live non-whitelisted nonce, r = threshold - k.
        r <= 0 -> CRITICAL ; r == 1 -> HIGH.
State escalation: time_lock == 0 (a state, not an event) or a C1/C2 event, with a member nonce present, lifts WARN -> HIGH.
Whitelisted nonces: N1 shows as INFO, are excluded from k and F1; with weak safeguards they show as WARN.
"""
from collections import defaultdict
VOTE = 2
LEVELS = {'OK': 0, 'INFO': 1, 'WARN': 2, 'HIGH': 3, 'CRITICAL': 4}


class Engine:
    def __init__(self, multisig, members=(), threshold=None, time_lock=None, config_authority=None, whitelist=(), masks=None, rent_collector=None):
        self.multisig = multisig
        self.members = set(members)
        self.masks = dict(masks or {m: 7 for m in self.members})
        self.threshold, self.time_lock, self.config_authority = threshold, time_lock, config_authority
        self.whitelist = set(whitelist)
        self.nonces, self.c_events, self.u1 = {}, [], []
        self.alerts, self._seen, self.level = [], set(), 'OK'
        self.rent_collector, self.spending_limits = rent_collector, []  # spending_limits: current SpendingLimit accounts (state, replaced on every snapshot)
        self.proposals = []  # Active/Approved proposals (scan only)
        self._past = {}  # last value seen in past (observe_only) config events, per field

    def _n(self, addr):
        return self.nonces.setdefault(addr, dict(nonce=addr, authority=None, created_ts=None, created_sig=None, payer=None, signers=[], alive=True, a2=None, init_authority=None, creation_unknown=False, auth_confirmed=False))

    def feed(self, ev):
        if ev.get('failed'): return []  # failed transactions changed no state
        t = ev['type']
        if t == 'nonce_init':
            n = self._n(ev['nonce']); n.update(authority=ev['authority'], init_authority=ev['authority'], created_ts=ev['ts'], created_sig=ev['sig'], payer=ev['payer'], signers=ev['signers'])
        elif t == 'nonce_authorize':
            n = self._n(ev['nonce'])
            cur = ev.get('old_authority') or n['authority']  # the signing authority of this very instruction is the holder at that time
            if cur in self.members and ev['new_authority'] not in self.members:
                n['a2'] = {'ts': ev['ts'], 'sig': ev['sig'], 'to': ev['new_authority'], 'from': cur}
            if not n['auth_confirmed']: n.update(authority=ev['new_authority'])  # authority read from the chain (GPA) is not overwritten by history: history only feeds A2
        elif t == 'nonce_withdraw':
            if ev['closed'] and ev['nonce'] in self.nonces: self.nonces[ev['nonce']]['alive'] = False
        elif t == 'nonce_advance':
            n = self.nonces.get(ev['nonce'])
            auth = ev.get('authority') or (n['authority'] if n else None)  # the authority that signed THIS advance decides (the nonce may have been handed over since)
            if auth in self.members and ev.get('squads_ops'):
                self.u1.append({'sig': ev['sig'], 'ts': ev['ts'], 'nonce': ev['nonce'], 'authority': auth, 'ops': ev['squads_ops']})
        elif t == 'ms_create':
            self.members = set(ev['members']); self.masks = dict(ev.get('masks') or {m: 7 for m in ev['members']})
            self.threshold, self.time_lock, self.config_authority = ev['threshold'], ev['time_lock'], ev['config_authority']
        elif t == 'ms_config':
            for a in ev['actions']: self._action(a, ev)
        elif t == 'spending_limits': self.spending_limits = ev['limits']
        elif t == 'nonce_state':  # live snapshot from getProgramAccounts / getAccountInfo
            n = self._n(ev['nonce']); n.update(authority=ev['authority'], alive=ev['alive'])
            if ev.get('gpa'): n['auth_confirmed'] = True
            if 'creation_unknown' in ev: n['creation_unknown'] = ev['creation_unknown']
            for k in ('created_ts', 'created_sig', 'payer', 'signers', 'init_authority'):
                if ev.get(k) and not n.get(k): n[k] = ev[k]
        return self._evaluate(ev)

    def _c(self, code, ev, text):
        if code == 'C3' and ev.get('sig') and any(c['code'] == 'C3' and c['sig'] == ev['sig'] and c['text'] == text for c in self.c_events): return  # member history and multisig history both read the same tx
        self.c_events.append({'code': code, 'ts': ev['ts'], 'sig': ev.get('sig'), 'text': text, 'proposed': ev.get('proposed', False), 'past': bool(ev.get('observe_only'))})

    def _action(self, a, ev):
        """Live/applied events compare with the engine's current value. observe_only = past event read from history: the engine already
        holds the post-event value, so compare with the previous past event of the same field instead and never let it raise the posture."""
        v = a['variant']; past = bool(ev.get('observe_only'))
        tag = ' (past)' if past else (' (proposed)' if ev.get('proposed') else ' (applied)')
        apply = not ev.get('proposed') and not past and not ev.get('history')  # history: a real event read from the past, the state already holds its (or a later) value
        def prev(field, cur):
            if not past: return cur
            return self._past.get(field)  # None for the first past event: before-value unknown, no lowering is claimed
        def seen(field, new):
            if past and not ev.get('proposed'): self._past[field] = new
        if v == 'SetTimeLock':
            new = a['newTimeLock']; p = prev('time_lock', self.time_lock)
            if p is not None and new < p: self._c('C1', ev, f"time_lock {p}s -> {new}s{tag}")
            seen('time_lock', new)
            if apply: self.time_lock = new
        elif v == 'ChangeThreshold':
            new = a['newThreshold']; p = prev('threshold', self.threshold)
            if p is not None and new < p: self._c('C2', ev, f"threshold {p} -> {new}{tag}")
            seen('threshold', new)
            if apply: self.threshold = new
        elif v == 'AddMember':
            k = a['newMember']['key']; self._c('C3', ev, f"member added {k}{tag}")
            if apply: self.members.add(k); self.masks[k] = a['newMember']['permissions']['mask']
        elif v == 'RemoveMember':
            self._c('C3', ev, f"member removed {a['oldMember']}{tag}")
            if apply: self.members.discard(a['oldMember'])
        elif v == 'SetConfigAuthority':
            self._c('C4', ev, f"config_authority -> {a['newConfigAuthority']}{tag}")
            if apply: self.config_authority = a['newConfigAuthority']
        elif v == 'AddSpendingLimit':
            self._c('C5', ev, f"spending limit added (mint {a.get('mint')}, amount {a.get('amount')}, {len(a.get('members') or [])} member(s), {len(a.get('destinations') or [])} destination(s); members can spend without a proposal){tag}")
        elif v == 'RemoveSpendingLimit': self._c('C6', ev, f"spending limit removed {a.get('spendingLimit')}{tag}")
        elif v == 'SetRentCollector':
            self._c('C7', ev, f"rent_collector -> {a.get('newRentCollector')}{tag}")
            if apply: self.rent_collector = a.get('newRentCollector')

    # ---- judgement ------------------------------------------------------
    def member_nonces(self):
        return [n for n in self.nonces.values() if n['alive'] and n['authority'] in self.members]

    def quorum(self):
        """(k, r, holders): voters holding a live non-whitelisted member nonce."""
        holders = {n['authority'] for n in self.member_nonces() if n['nonce'] not in self.whitelist and self.masks.get(n['authority'], 0) & VOTE}
        k = len(holders)
        return k, (self.threshold - k if self.threshold else None), holders

    def self_created(self, n):
        """S1: the member itself paid and signed the creation (only other signer = the nonce key), and authority never moved. Unknown creation -> False."""
        a = n['authority']
        return bool(a in self.members and n.get('payer') == a and n.get('init_authority') == a and not n.get('a2')
                    and set(n.get('signers') or []) <= {a, n['nonce']} and a in (n.get('signers') or []))

    def weak(self):
        return self.time_lock == 0 or any(c['code'] in ('C1', 'C2') and not c['past'] for c in self.c_events)

    def signals(self):
        s, mn = {}, self.member_nonces()
        weak = self.weak()
        for n in mn:
            wl = n['nonce'] in self.whitelist
            lv = ('WARN' if weak else 'INFO') if wl else 'WARN'
            if not wl and self.self_created(n):
                s[('S1', n['nonce'])] = ('WARN', 'S1', f"nonce {n['nonce']} was created and paid by its own authority, member {n['authority']} (self-created, no outside funder)")
                continue
            s[('N1', n['nonce'])] = (lv, 'N1', f"nonce {n['nonce']} has member {n['authority']} as authority" + (' [whitelisted]' if wl else ''))
        for n in self.nonces.values():
            if not n['alive']: continue
            if any(x in self.members for x in [n.get('payer')] + list(n.get('signers') or [])) and n['nonce'] not in self.whitelist and not self.self_created(n):
                s[('N2', n['nonce'])] = ('HIGH', 'N2', f"member signed/paid creation of nonce {n['nonce']} (authority {n['authority']})")
            if n.get('a2'):  # whitelist does not cover a hand-over to a non-member
                a = n['a2']; s[('A2', n['nonce'])] = ('HIGH', 'A2', f"authority of member nonce {n['nonce']} moved {a['from']} -> non-member {a['to']}")
        by = defaultdict(set)
        for n in mn:
            if n['nonce'] not in self.whitelist and n.get('payer'): by[n['payer']].add(n['authority'])
        for payer, auth in by.items():
            if len(auth) >= 2: s[('F1', payer)] = ('CRITICAL', 'F1', f"one funder {payer} created nonces for {len(auth)} different members")
        for i, c in enumerate(self.c_events):  # past events: reference only; AddSpendingLimit with time_lock 0 = spend path with no delay at all
            s[(c['code'], c['sig'], i)] = ('INFO' if c['past'] else 'HIGH' if c['code'] == 'C5' and self.time_lock == 0 else 'WARN', c['code'], c['text'])
        for l in self.spending_limits:  # state: a limit that exists now is a spend path without proposal/quorum, whenever it was created
            s[('L5', l['address'])] = ('INFO', 'C5', f"spending limit {l['address']} exists (mint {l.get('mint')}, amount {l.get('amount')}, {l.get('period')}, {len(l.get('members') or [])} member(s), {len(l.get('destinations') or [])} destination(s))")
        for u in self.u1: s[('U1', u['sig'], u['nonce'])] = ('CRITICAL', 'U1', f"member nonce {u['nonce']} advanced with Squads ops {u['ops']} (post-hoc: attack in progress)")
        k, r, _ = self.quorum()
        if self.threshold and k:
            base = max([v[0] for key, v in s.items() if key[0] in ('N1', 'N2', 'A2')] or ['OK'], key=LEVELS.get)
            lv = 'CRITICAL' if r <= 0 else ('HIGH' if r == 1 else None)
            note = f"k={k} vote-holders with nonces, threshold={self.threshold}, r={r}"
            if self.time_lock == 0: note += ', time_lock=0 (no delay window)'
            voter = lambda m: m in self.members and bool(self.masks.get(m, 0) & VOTE)  # only vote-permission members can restore the original rule
            vn = {n['nonce'] for n in mn if voter(n['authority'])}
            def n2(n): return voter(n['authority']) or any(voter(x) for x in [n.get('payer')] + list(n.get('signers') or []))
            esc = any(key[0] == 'F1' for key in s) or any(key[0] == 'U1' and key[2] in vn for key in s) \
                or any(key[0] == 'A2' and voter(self.nonces[key[1]]['a2']['from']) for key in s) \
                or any(key[0] == 'N2' and n2(self.nonces[key[1]]) for key in s) \
                or any(not self.self_created(n) and n['nonce'] not in self.whitelist for n in mn if n['nonce'] in vn)
            if not esc: lv = 'HIGH' if r <= 0 else None  # only self-created nonces: WARN cap, but a threshold-sized set of such holders is still HIGH
            elif lv is None and self.weak() and base == 'WARN': lv = 'HIGH'
            if lv: s[('P', lv)] = (lv, 'P', 'posture ' + lv + ': ' + note)
        return s

    def _evaluate(self, ev):
        sig = self.signals()
        self.level = max([v[0] for v in sig.values()] or ['OK'], key=LEVELS.get)
        self._seen &= set(sig)
        new = [k for k in sig if k not in self._seen]
        out = []
        if new:
            self._seen.update(new)
            a = {'ts': ev['ts'], 'level': max((sig[k][0] for k in new), key=LEVELS.get), 'posture': self.level,
                 'codes': sorted({sig[k][1] for k in new}), 'sig': ev.get('sig'), 'messages': [sig[k][2] for k in new],
                 'k': self.quorum()[0], 'r': self.quorum()[1], 'threshold': self.threshold}
            self.alerts.append(a); out.append(a)
        return out

    def min_removals(self):
        """Members that must be replaced so that quorum can no longer be met by nonce holders: k - threshold + 1 (>=0)."""
        k, _, _ = self.quorum()
        return max(0, k - (self.threshold or 0) + 1)
