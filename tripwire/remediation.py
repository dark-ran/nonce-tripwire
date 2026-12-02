"""Remediation DRAFTS. Nothing is sent: human-readable text + parameters for @sqds/multisig calls."""
DAY = 86400


def drafts(state, nonces, whitelist=(), suggested_time_lock=DAY, multisig='<MULTISIG>', proposals=(), now=None):
    out = []
    holders = sorted({n['authority'] for n in nonces if n['alive'] and n['authority'] in state['members']})
    auto = state.get('config_authority') in (None, '1' * 32)
    for m in holders:  # min_removals members suffice; replacing every holder is recommended
        mine = [n['nonce'] for n in nonces if n['alive'] and n['authority'] == m]
        if auto:
            call = {'fn': 'multisig.instructions.configTransactionCreate', 'params': {
                'multisigPda': multisig, 'creator': '<ANY_PROPOSER_MEMBER>', 'transactionIndex': '<multisig.transactionIndex + 1>',
                'actions': [{'__kind': 'RemoveMember', 'oldMember': m},
                            {'__kind': 'AddMember', 'newMember': {'key': '<NEW_MEMBER_KEY>', 'permissions': {'mask': 7}}}],
                'memo': 'Tripwire: replace member holding durable nonce'},
                'then': ['proposalCreate', 'proposalApprove x threshold', 'configTransactionExecute']}
        else:
            call = {'fn': 'multisig.instructions.multisigRemoveMember + multisigAddMember', 'params': {
                'multisigPda': multisig, 'configAuthority': state['config_authority'], 'rentPayer': '<RENT_PAYER>', 'oldMember': m,
                'newMember': {'key': '<NEW_MEMBER_KEY>', 'permissions': {'mask': 7}}}, 'then': []}
        out.append({'id': f'replace_member:{m}', 'severity': 'WARN' if all(n.get('self_created') for n in nonces if n['alive'] and n['authority'] == m) else 'CRITICAL', 'kind': 'replace_member', 'min_removals_hint': 'k - threshold + 1', 'target': m,
                    'explanation_ko': f'멤버 {m}가 권한자인 durable nonce({", ".join(mine)})가 있습니다. 이 키로 미리 서명된 트랜잭션은 '
                                      '멤버를 교체하면 Squads가 NotAMember로 거부합니다. 새 키로 교체하는 config 제안을 만들고 정족수가 승인·실행하세요. '
                                      '키 교체 전에 해당 멤버가 새 키를 안전하게 발급·보관했는지 확인하십시오.',
                    'explanation_en': f'Member {m} is authority of live durable nonce(s) {", ".join(mine)}. Pre-signed transactions from this key stop '
                                      'working once the member is replaced (Squads rejects non-members). Propose the replacement and have a quorum approve and execute it.',
                    'call': call, 'whitelisted': all(x in whitelist for x in mine),
                    'limits': 'Only effective if quorum members are reachable; the nonce itself stays alive (holder can advance it, an attacker-held authority cannot be revoked by us).'})
    if state.get('time_lock') == 0 or state.get('time_lock') is None:
        if auto:
            call = {'fn': 'multisig.instructions.configTransactionCreate', 'params': {
                'multisigPda': multisig, 'actions': [{'__kind': 'SetTimeLock', 'newTimeLock': suggested_time_lock}], 'memo': 'Tripwire: restore time lock'},
                'then': ['proposalCreate', 'proposalApprove x threshold', 'configTransactionExecute']}
        else:
            call = {'fn': 'multisig.instructions.multisigSetTimeLock', 'params': {
                'multisigPda': multisig, 'configAuthority': state['config_authority'], 'timeLock': suggested_time_lock}, 'then': []}
        out.append({'id': 'restore_time_lock', 'severity': 'WARN', 'kind': 'restore_time_lock', 'target': multisig,
                    'explanation_ko': f'시간잠금이 0초입니다. {suggested_time_lock}초로 올리면 승인된 제안이 실행되기 전에 사람이 보고 대응할 수 있는 대기 구간이 생깁니다.',
                    'explanation_en': f'time_lock is 0s. Raising it to {suggested_time_lock}s creates a window between approval and execution in which humans can react.',
                    'call': call, 'limits': 'Changing config itself goes through the same quorum; with time_lock 0 the change executes immediately.'})
    for m in holders:
        out.append({'id': f'self_invalidate:{m}', 'severity': 'INFO', 'kind': 'self_invalidate', 'target': m,
                    'explanation_ko': f'{m}가 직접 정상 키라면 System.AdvanceNonce로 nonce를 갱신해 그 nonce로 만든 사전서명을 무효화할 수 있습니다. 권한자가 공격자면 불가능합니다.',
                    'explanation_en': f'If {m} is an honest holder it can call System.AdvanceNonce to invalidate transactions pre-signed on that nonce. Impossible if the authority is the attacker.',
                    'call': {'fn': 'SystemProgram.nonceAdvance', 'params': {'noncePubkey': [n['nonce'] for n in nonces if n['authority'] == m and n['alive']], 'authorizedPubkey': m}, 'then': []},
                    'limits': 'Needs the holder key; a key already compromised cannot be trusted to do this.'})
    out += cancel_drafts(state, proposals, multisig, now)
    return out


def cancel_drafts(state, proposals, multisig, now=None):
    """Approved proposals can be cancelled by `threshold` cancel votes (local validator test, devnet/RESULT.md); Active ones cannot (InvalidProposalStatus).
    Only useful while the time lock has not elapsed; time_lock 0 means no window at all."""
    import time
    now = now if now is not None else time.time(); tl = state.get('time_lock') or 0; out = []
    th = state.get('threshold')
    for p in proposals:
        i = p['transaction_index']
        if p['status'] == 'Active':
            out.append({'id': f'active_proposal:{i}', 'severity': 'INFO', 'kind': 'active_proposal', 'target': p['proposal'],
                        'explanation_ko': f'제안 {i}는 Active(승인 진행 중)입니다. 이 상태에서는 proposalCancel을 쓸 수 없습니다(시험: InvalidProposalStatus). 정족수가 승인하기 전까지 지켜보세요.',
                        'explanation_en': f'Proposal {i} is Active. proposalCancel does not work in this state (tested: InvalidProposalStatus); watch it until it is approved.',
                        'approved_by': p['approved'], 'call': None})
            continue
        left = None if p.get('timestamp') is None else p['timestamp'] + tl - now
        if left is None:
            sev, eff = 'CRITICAL', True
            ko = f'제안 {i}는 Approved이지만 승인 시각을 읽지 못해 시간잠금이 남았는지 알 수 없습니다. 아직 실행되지 않았다면 취소 투표가 가능하므로 즉시 확인하세요.'
            en = f'Proposal {i} is Approved but its approval timestamp could not be read, so the remaining time lock is unknown. If it has not been executed it can still be cancelled; check now.'
        elif tl == 0:
            sev, eff = 'CRITICAL', False
            ko = f'제안 {i}는 Approved이고 time_lock이 0이라 실행을 막을 시간이 없습니다(승인 즉시 실행 가능, 이미 실행됐을 수 있음). 취소 투표는 실행 전에 끝나야만 의미가 있습니다.'
            en = f'Proposal {i} is Approved and time_lock is 0: there is no window in which execution can be stopped (it can be executed immediately).'
        elif left > 0:
            sev, eff = 'CRITICAL', True
            ko = f'제안 {i}는 Approved이고 시간잠금이 {int(left)}초 남았습니다. 이 안에 멤버 {th}명이 proposalCancel로 취소 투표를 하면 제안이 Cancelled가 되어 시간잠금 뒤에도 실행되지 않습니다(로컬 시험). 키가 노출되지 않은 정상 멤버가 투표하세요.'
            en = f'Proposal {i} is Approved with {int(left)}s of time lock left. {th} members casting proposalCancel in that window turns it Cancelled so it cannot be executed afterwards (tested locally). Use members whose keys are not exposed.'
        else:
            sev, eff = 'CRITICAL', True
            ko = f'제안 {i}는 Approved이고 시간잠금이 이미 지났습니다. 아직 실행되지 않았다면 취소 투표가 가능하지만 공격자가 먼저 실행할 수 있으니 즉시 투표하세요.'
            en = f'Proposal {i} is Approved and its time lock has passed. If it has not been executed it can still be cancelled, but the attacker can execute first; vote now.'
        out.append({'id': f'cancel_proposal:{i}', 'severity': sev, 'kind': 'cancel_approved_proposal', 'target': p['proposal'], 'effective_window': eff, 'seconds_left': None if left is None else (max(0, int(left)) if tl else 0),
                    'explanation_ko': ko, 'explanation_en': en, 'approved_by': p['approved'],
                    'call': {'fn': 'multisig.instructions.proposalCancel', 'params': {'multisigPda': multisig, 'transactionIndex': i, 'member': '<EACH_VOTING_MEMBER_NOT_EXPOSED>'},
                             'then': [f'repeat for {th} distinct members (cancel threshold = multisig threshold)']},
                    'limits': 'Needs Vote permission and `threshold` distinct members. Not tested on batches.'})
    return out
