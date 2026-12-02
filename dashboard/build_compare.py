"""Builds dashboard/compare.json (+ compare.js wrapper for file:// use). Excerpts are raw lines copied from comparison/out/* (작업 폴더에서만: ../../검증_Tripwire/out/*); nothing is edited.
Judgements (yes/no/unknown per row) are written here by hand from those outputs and from RESULT.md; each cites its source file."""
import json, os
HERE = os.path.dirname(os.path.abspath(__file__))
# 공개 저장소에서는 comparison/(= 검증_Tripwire 사본, repos/·node_modules 제외), 작업 폴더에서는 ../검증_Tripwire
BASE = next(b for b in (os.path.join(HERE, '..', 'comparison'), os.path.join(HERE, '..', '..', '검증_Tripwire')) if os.path.isdir(os.path.join(b, 'out')))
BASE_NAME = 'comparison'; OUT = os.path.join(BASE, 'out')
TW = 'tripwire_scan_v2.json' if os.path.exists(os.path.join(OUT, 'tripwire_scan_v2.json')) else 'tripwire_scan.json'


def grab(fn, marker, n=1):
    L = open(os.path.join(OUT, fn), encoding='utf-8').read().split('\n')
    i = next(i for i, l in enumerate(L) if marker in l)
    return {'source': f'{BASE_NAME}/out/{fn}', 'line': i + 1, 'text': '\n'.join(L[i:i + n])}


def sample():
    """eval/compare_sample.json(91개 실행)에서 도구별 합계를 계산한다."""
    rows = json.load(open(os.path.join(HERE, '..', 'eval', 'compare_sample.json')))['rows']
    def agg(rs):
        o = {}
        for t in ('tripwire', 'nonceguard', 'overwatch'):
            o[t] = {'alerts': sum(r[t]['alerts'] for r in rs), 'critical': sum(r[t]['critical'] for r in rs), 'multisigs_with_alerts': sum(1 for r in rs if r[t]['alerts'] > 0), 'failed': sum(1 for r in rs if not r[t]['ok'])}
        return o
    return {'source': 'eval/compare_sample.json (91행)', 'all': {'n': len(rows), **agg(rows)}, 'without_drift': {'n': len(rows) - 1, **agg([r for r in rows if r['set'] != 'drift'])}}


def build():
    tools = [
        {'id': 'nonceguard', 'name': 'solana-nonce-guard', 'run': '정식 실행', 'run_note': 'cargo build --release 후 CLI scan, 공개 RPC(429 다수: 일부 tx 조회 실패 가능)', 'condition': '멀티시그 주소만 있으면 됨(일회성 스냅숏)',
         'excerpts': [grab('nonceguard_scan.json', '"created_by": "FMJn', 1), grab('nonceguard_scan.json', '"reason": "Durable nonce account created by UNKNOWN wallet FMJnBkVpHj5JzN7w4XFysCwY931CYSYk1DsXzqNi7YPF for signer 39Jy', 1),
                      grab('nonceguard_scan.json', 'RAPID EXECUTION', 1), grab('nonceguard_scan.json', 'MEDIUM: Current threshold', 2)]},
        {'id': 'overwatch', 'name': 'Overwatch', 'run': '하네스(정식 아님)', 'run_note': 'pnpm·Postgres 없이 collectSnapshot+diffSnapshots를 직접 호출. 정식 파이프라인(indexer·DB·알림)은 실행하지 않음', 'condition': '이전 스냅숏이 있어야 경보(prev=null이면 0건). 하네스의 이전 스냅숏은 nonce 없는 상태로 둠',
         'excerpts': [grab('overwatch_harness_scan.txt', 'EVENTS 2', 2), grab('overwatch_harness_scan.txt', 'EVENTS(prev=null', 1)]},
        {'id': 'custosnox', 'name': 'custos-nox', 'run': '정식 실행 + 하네스', 'run_note': '--validate 통과, 데몬 75초 경보 0건(정식). registry.dispatch 하네스는 계정 데이터를 previousData=null로 투입', 'condition': '감시할 nonce·멀티시그 주소를 CUSTOS_WATCH로 미리 지정해야 함. 변경 감시라 기존 상태엔 침묵',
         'excerpts': [grab('custosnox_daemon_75s.txt', 'subscribe account=7s7s', 1), grab('custosnox_daemon_75s.txt', 'exit 124', 1), grab('custosnox_harness.txt', 'previousData=null(첫 관측) -> alerts=0', 1),
                      grab('custosnox_harness.txt', '"detector":"privileged-nonce"', 1)]},
        {'id': 'tripwire', 'name': 'Nonce Tripwire', 'run': '정식 실행(scan)', 'run_note': f'python3 -m tripwire scan, 공개 RPC, 출력 파일 {TW}. 전송 거래 없음', 'condition': '멀티시그 주소만 있으면 됨(System GPA로 멤버 nonce를 스스로 찾음). 이전 스냅숏 불필요',
         'excerpts': [grab(TW, '"level": "CRITICAL"', 1), grab(TW, '"quorum"', 4), grab(TW, '"min_removals"', 1), grab(TW, 'one funder', 1), grab(TW, '"fn": "multisig.instructions.multisigRemoveMember', 1)]},
    ]
    if TW.endswith('v2.json'):
        d = json.load(open(os.path.join(OUT, TW)))
        for r in d.get('remediation', []):
            if r['kind'] == 'cancel_approved_proposal': tools[3]['excerpts'].append(grab(TW, f'"id": "{r["id"]}"', 1)); tools[3]['excerpts'].append(grab(TW, 'is Approved and time_lock is 0: there is no window', 1)); break
    Y, N, U, P = 'yes', 'no', 'unknown', 'partial'
    rows = [
        {'item': '멤버 키가 권한자인 nonce 2개 탐지', 'cells': {
            'nonceguard': [Y, '7s7s…·EmYE… 둘 다 critical (nonceguard_scan.json)'], 'overwatch': [Y, 'SIGNER_NONCE_ACCOUNT_CREATED 2건 CRITICAL, 단 prev가 있을 때만'],
            'custosnox': [P, '지정한 nonce 2개에 한해 privileged-nonce critical(첫 관측일 때만). 멤버로 찾아내지는 않음'], 'tripwire': [Y, 'System GPA로 직접 찾음. N1 2건']}},
        {'item': '같은 지불자 묶음 F1 (한 펀더가 서로 다른 멤버 2명의 nonce 생성)', 'cells': {
            'nonceguard': [N, '둘 다 created_by FMJn… 를 표시하지만 nonce마다 별개 문구, 묶음 신호 없음'], 'overwatch': [N, '출력·소스에 생성자 필드 없음'],
            'custosnox': [N, '지불자 정보를 읽지 않음'], 'tripwire': [Y, 'F1: "one funder FMJn… created nonces for 2 different members"']}},
        {'item': '투표 권한 기준 정족수 k·r', 'cells': {
            'nonceguard': [N, '정족수 계산 없음(권고문에 threshold 2/5 < 4 언급만)'], 'overwatch': [P, '"2 signer(s) now have one; 2 are needed" — 서로 다른 보유 멤버 수 ≥ 최소 threshold. mask(투표 권한) 구분·r=1 단계 없음'],
            'custosnox': [N, '계정 1개만 보고 멤버·threshold와 연결하지 않음'], 'tripwire': [Y, 'quorum k=2, r=0 (Vote 권한 멤버 중 보유자)']}},
        {'item': '최소 제거(교체) 수', 'cells': {
            'nonceguard': [N, '없음'], 'overwatch': [N, '없음'], 'custosnox': [N, '없음'], 'tripwire': [Y, 'min_removals: 1']}},
        {'item': 'controlled 멀티시그 분기 대응 초안', 'cells': {
            'nonceguard': [N, '권고 문구만(의심 nonce 조사 등)'], 'overwatch': [N, 'explanation 문장뿐, 조치 초안 없음'], 'custosnox': [N, 'webhook/stdout 경보만'],
            'tripwire': [Y, 'config_authority가 있어 multisigRemoveMember + multisigAddMember 직접 명령으로 분기(자율형이면 config 제안). 전송하지 않음']}},
        {'item': '시간잠금 중 Approved 제안 취소 초안', 'cells': {
            'nonceguard': [N, '없음'], 'overwatch': [N, '없음'], 'custosnox': [N, '없음'],
            'tripwire': [Y, 'proposals 2건(index 8·9, Approved)에 대해 cancel_proposal 초안이 나옴. 단 time_lock 0이라 "there is no window in which execution can be stopped"로 표시(실행 창 없음, 이미 실행됐을 수 있음)'] if TW.endswith('v2.json') else [P, '기능은 코드·로컬 시험(devnet/RESULT.md)에 있으나 이 Drift 출력(tripwire_scan.json)은 그 기능 추가 전에 실행되어 proposals 필드가 없음']}},
        {'item': '사후 패턴(공격 실행)', 'cells': {
            'nonceguard': [Y, 'RAPID EXECUTION: 4슬롯 안 durable nonce tx 2건 (critical)'], 'overwatch': [N, '이 실행에서 해당 이벤트 없음'], 'custosnox': [N, '이 실행에서 해당 없음'],
            'tripwire': [P, 'scan은 현재 상태 중심. 공격 실행(U1)은 이력 읽기·backtest 재생에서 CRITICAL(사후)']}},
    ]
    return {'target': '2LW6PSEjp81xSEttWwXDB6Etb1eKdhYPbFEojYbyhx88', 'target_desc': 'Drift 멀티시그 (Squads v4, 2/5, time_lock 0, controlled)', 'run_date': '2026-12-01',
            'note': '출력 원문 발췌는 comparison/out 파일의 줄을 그대로 복사했다(값 수정 없음). 판정 칸의 설명은 같은 출력과 comparison/RESULT.md에 근거한 요약이다. 네 도구를 같은 멀티시그에 돌린 것은 Drift 1개이고, 아래 91개 표는 Tripwire·nonce-guard·Overwatch(하네스) 세 도구를 같은 멀티시그 91개에 실행한 결과다(custos-nox는 감시 대상을 미리 지정해야 해서 제외, eval/compare_sample.md).',
            'sample': sample(), 'tools': tools, 'rows': [{'item': r['item'], 'cells': {k: {'status': v[0], 'note': v[1]} for k, v in r['cells'].items()}} for r in rows]}


if __name__ == '__main__':
    d = build(); json.dump(d, open(os.path.join(HERE, 'compare.json'), 'w'), ensure_ascii=False, indent=1)
    open(os.path.join(HERE, 'compare.js'), 'w').write('window.COMPARE_DATA = ' + json.dumps(d, ensure_ascii=False) + ';\n'); print('ok', TW)
