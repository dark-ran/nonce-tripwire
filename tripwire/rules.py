"""Rule engine (design v2). Feed events in time order; get alerts.

Levels: INFO < WARN < HIGH < CRITICAL
Signals
  N1  nonce account whose authority is a multisig member (alone: WARN; anyone can name any key as authority -> spam risk)
  N2  a member signed / paid the nonce-creation transaction                         -> HIGH
  F1  one fee payer/funder created nonces for >= 2 different members               -> CRITICAL
  A2  authority of a member-held nonce was handed to a non-member (AuthorizeNonce) -> HIGH
  C1  time_lock lowered, C2 threshold lowered, C3 member added/removed, C4 config_authority changed -> WARN (events)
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
    def __init__(self, multisig, members=(), threshold=None, time_lock=None, config_authority=None, whitelist=(), slack=0, masks=None):
        self.multisig = multisig
        self.members = set(members)
        self.masks = dict(masks or {m: 7 for m in self.members})
        self.threshold, self.time_lock, self.config_authority = threshold, time_lock, config_authority
        self.whitelist = set(whitelist)
        self.nonces, self.c_events, self.u1 = {}, [], []
        self.alerts, self._seen, self.level = [], set(), 'OK'
        self.proposals = []  # Active/Approved proposals (scan only)

    def _n(self, addr):
        return self.nonces.setdefault(addr, dict(nonce=addr, authority=None, created_ts=None, created_sig=None, payer=None, signers=[], alive=True, a2=None, init_authority=None))

    def feed(self, ev):
        if ev.get('failed'): return []  # failed transactions changed no state
        t = ev['type']
        if t == 'nonce_init':
            n = self._n(ev['nonce']); n.update(authority=ev['authority'], init_authority=ev['authority'], created_ts=ev['ts'], created_sig=ev['sig'], payer=ev['payer'], signers=ev['signers'])
        elif t == 'nonce_authorize':
            n = self._n(ev['nonce'])
            cur = n['authority'] or ev.get('old_authority')  # creation not in the member's history (outside-created nonce): the signing authority of this very instruction is the holder
            if cur in self.members and ev['new_authority'] not in self.members:
                n['a2'] = {'ts': ev['ts'], 'sig': ev['sig'], 'to': ev['new_authority'], 'from': cur}
            n.update(authority=ev['new_authority'])
        elif t == 'nonce_withdraw':
            if ev['closed'] and ev['nonce'] in self.nonces: self.nonces[ev['nonce']]['alive'] = False
        elif t == 'nonce_advance':
            n = self.nonces.get(ev['nonce'])
            if n and n['authority'] in self.members and ev.get('squads_ops'):
                self.u1.append({'sig': ev['sig'], 'ts': ev['ts'], 'nonce': ev['nonce'], 'authority': n['authority'], 'ops': ev['squads_ops']})
        elif t == 'ms_create':
            self.members = set(ev['members']); self.masks = dict(ev.get('masks') or {m: 7 for m in ev['members']})
            self.threshold, self.time_lock, self.config_authority = ev['threshold'], ev['time_lock'], ev['config_authority']
        elif t == 'ms_config':
            for a in ev['actions']: self._action(a, ev)
        elif t == 'nonce_state':  # live snapshot from getProgramAccounts / getAccountInfo
            n = self._n(ev['nonce']); n.update(authority=ev['authority'], alive=ev['alive'])
            for k in ('created_ts', 'created_sig', 'payer', 'signers', 'init_authority'):
                if ev.get(k) and not n.get(k): n[k] = ev[k]
        return self._evaluate(ev)

    def _c(self, code, ev, text):
        self.c_events.append({'code': code, 'ts': ev['ts'], 'sig': ev.get('sig'), 'text': text, 'proposed': ev.get('proposed', False)})

    def _action(self, a, ev):
        v = a['variant']; tag = ' (proposed)' if ev.get('proposed') else ' (applied)'
        apply = not ev.get('proposed') and not ev.get('observe_only')
        if v == 'SetTimeLock':
            new = a['newTimeLock']
            if self.time_lock is not None and new < self.time_lock: self._c('C1', ev, f"time_lock {self.time_lock}s -> {new}s{tag}")
            if apply: self.time_lock = new
        elif v == 'ChangeThreshold':
            new = a['newThreshold']
            if self.threshold is not None and new < self.threshold: self._c('C2', ev, f"threshold {self.threshold} -> {new}{tag}")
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
        return self.time_lock == 0 or any(c['code'] in ('C1', 'C2') for c in self.c_events)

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
            if n.get('a2') and n['nonce'] not in self.whitelist:
                a = n['a2']; s[('A2', n['nonce'])] = ('HIGH', 'A2', f"authority of member nonce {n['nonce']} moved {a['from']} -> non-member {a['to']}")
        by = defaultdict(set)
        for n in mn:
            if n['nonce'] not in self.whitelist and n.get('payer'): by[n['payer']].add(n['authority'])
        for payer, auth in by.items():
            if len(auth) >= 2: s[('F1', payer)] = ('CRITICAL', 'F1', f"one funder {payer} created nonces for {len(auth)} different members")
        for i, c in enumerate(self.c_events): s[(c['code'], c['sig'], i)] = ('WARN', c['code'], c['text'])
        for u in self.u1: s[('U1', u['sig'], u['nonce'])] = ('CRITICAL', 'U1', f"member nonce {u['nonce']} advanced with Squads ops {u['ops']} (post-hoc: attack in progress)")
        k, r, _ = self.quorum()
        if self.threshold and k:
            base = max([v[0] for key, v in s.items() if key[0] in ('N1', 'N2', 'A2')] or ['OK'], key=LEVELS.get)
            lv = 'CRITICAL' if r <= 0 else ('HIGH' if r == 1 else None)
            note = f"k={k} vote-holders with nonces, threshold={self.threshold}, r={r}"
            if self.time_lock == 0: note += ', time_lock=0 (no delay window)'
            esc = any(key[0] in ('F1', 'A2', 'U1', 'N2') for key in s) or any(not self.self_created(n) and n['nonce'] not in self.whitelist for n in mn)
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
                 'codes': sorted({sig[k][1] for k in new}), 'sig': ev.get('sig'), 'messages': [sig[k][2] for k in new]}
            self.alerts.append(a); out.append(a)
        return out

    def min_removals(self):
        """Members that must be replaced so that quorum can no longer be met by nonce holders: k - threshold + 1 (>=0)."""
        k, _, _ = self.quorum()
        return max(0, k - (self.threshold or 0) + 1)
