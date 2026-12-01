"""Builds the repetition tables (devnet/runs/*.json) as markdown. usage: python3 devnet/summarize.py"""
import json, os
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'runs')
def L(n): return json.load(open(os.path.join(D, n)))
def short(x):
    if isinstance(x, dict): x = x['result'] + (f" [t+{x['elapsed_s']}s, time_lock {x['time_lock_now']}]" if 'elapsed_s' in x else '')
    return str(x)
def row(f, runs, keys):
    for k, label in keys:
        print(f'| {label} | ' + ' | '.join(short(f(r)[k] if not isinstance(k, tuple) else f(r)[k[0]][k[1]]) for r in runs) + ' |')
runs = [1, 2, 3]; hdr = '| 시험 | 1회 | 2회 | 3회 |\n|---|---|---|---|'
ex = lambda r: (lambda d: {'A1': d['a1']['ok'] and 'OK' or d['a1']['lines'][-2].split('Error Code: ')[1].split('. Error Message')[0].replace('. Error Number: ', ' (') + ')',
  **{k: (d[k]['ok'] and 'OK' or [x for x in d[k]['lines'] if 'Error Code' in x][0].split('Error Code: ')[1].split('. Error Message')[0].replace('. Error Number: ', ' (') + ')') for k in ('b1', 'b1c', 'b2', 'b2c', 'c')},
  'A2-1': 'OK' if d['a2'][0]['ok'] else 'FAIL', 'A2-2': 'OK' if d['a2'][1]['ok'] else 'FAIL', 'scan': f"exit {d['scan']['exit']} {d['scan']['level']} k={d['scan']['quorum']['k']} r={d['scan']['quorum']['r']}"})(L(f'extra_summary_run{r}.json'))
print('### extra (controlled, time_lock 0)\n' + hdr)
row(ex, runs, [(k, k) for k in ('A1', 'A2-1', 'A2-2', 'b1', 'b1c', 'b2', 'b2c', 'c', 'scan')])
for t in ('controlled', 'plain'):
    f = lambda r, t=t: L(f'timelock_summary_{t}_run{r}.json')
    keys = [('a_execute_P1_in_window_by_m1', 'a 시간잠금 중 공격자 m1 execute'), ('b_execute_P2_after_cancel_in_window_by_m1', 'b 취소 후 m1 execute'), ('b_cancel_votes', 'b 취소 투표(m2,e4,상태)'),
            ('active_cancel_attempt', 'Active 제안에 proposalCancel'), ('c_replaced_execute_P3_by_removed_m1', 'c 교체 뒤 제거된 m1 execute'), ('c_replaced_execute_P3_by_honest_m2', 'c 교체 뒤 정상 m2 execute'),
            ('d_raise_execute_Plate_after_60s_but_before_raise_by_m2', 'd time_lock 올린 직후 이미 Approved였던 제안 execute(올린 시간 전)'), ('d_raise_execute_Plate_after_raise_by_m2', 'd 올린 시간 경과 뒤 같은 제안 execute'),
            ('control_execute_P1_after_window_by_m2', '대조 P1 시간잠금 뒤 execute'), ('control_execute_P2_cancelled_after_window_by_m2', '대조 취소된 P2 시간잠금 뒤 execute')]
    if t == 'controlled': keys.insert(2, ('d_lower_to0_then_execute_P5_by_m1', 'd time_lock 0으로 낮춘 뒤 P5 execute(창 안)'))
    print(f'\n### timelock {t}\n' + hdr)
    row(f, runs, keys)
    print('| setup P1~P4(공격자 사전서명 2건씩, 결과·상태) | ' + ' | '.join('; '.join('/'.join(f(r)['setup_P%d' % i]) for i in (1, 2, 3, 4)) for r in runs) + ' |')
    print('| tripwire scan | ' + ' | '.join(f"exit {f(r)['scan']['exit']} {f(r)['scan']['level']} {f(r)['scan']['quorum']}" for r in runs) + ' |')
