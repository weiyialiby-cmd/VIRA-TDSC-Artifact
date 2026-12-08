"""Independent weighted-sum, lock-selection and receipt-order checks for synthetic sessions."""

import json
import time

from audit_reference import reference_round
from carat.core.types import AnchorStatus
from carat.protocol.anchors import AnchorStateRecord
from carat.protocol.selection import AuditSelector

def select_native(task,t,pids,root,anchor,nonce,config):
    """Invoke the actual A selector after a valid/no-anchor state and a locked root exist."""
    state=AnchorStateRecord(task,t,AnchorStatus.VALID_NO_ANCHOR if anchor is None else AnchorStatus.VALID_ANCHOR,
        anchor_value=anchor,delta_t=config['tolerance'],source_id='external-fixture-source')
    return AuditSelector(task,t,config['q_audit'],config['b_cap']).select(pids,root,state,nonce)


def check_protected_session(destination,design):
    """After process exit, independently replay arithmetic and inspect order, native selection and role views."""
    started=time.perf_counter();session=json.loads((destination/'session.json').read_text());checks=[]
    def check(name,condition):
        """Save every predicate, including failures, instead of converting failed sessions into missing samples."""
        checks.append({'check':name,'passed':bool(condition)})
    expected_roles=design['workers']+2
    check('role_completion',len(session['roles'])==expected_roles and session['exit_codes']==[0]*expected_roles and not session['terminated'])
    roles={r['role']:json.loads((destination/r['file']).read_text()) for r in session['roles']}
    check('no_role_errors',len(roles)==expected_roles and all(r['error'] is None for r in roles.values()))
    if not all(c['passed'] for c in checks): return {'passed':False,'checks':checks}
    p=roles['P'];a=roles['A'];rows=p['state']['rounds'];state=[design['initial_reputation']]*design['workers'];counts=[0]*design['workers']
    check('complete_rounds',len(rows)==6)
    check('P_public_key_only',p['state']['paillier_private_key_present'] is False)
    check('A_secret_key',a['state']['paillier_private_key_present'] is True)
    check('P_no_fixture_or_evaluator',not {'reports_integer','anchors','reference','oracle','private_key'}&set(p['state']['argument_config']))
    for row in rows:
        t=row['round'];prefix=f'round{t}:';pids={int(k):v for k,v in row['pid_by_worker'].items()};inverse={v:k for k,v in pids.items()}
        selected=[inverse[pid] for pid in row['selected']];order=[inverse[pid] for pid,_ in row['lock']['reports']]
        submissions=[[i,v] for i,v in enumerate(design['reports_integer'][t]) if v is not None]
        oracle=reference_round(state,counts,submissions,design['anchors'][t],selected,design,design['method'],order)
        check(prefix+'state_read',row['before']==state and row['counts_before']==counts)
        check(prefix+'accepted_and_rejected',set(order)=={i for i,v in submissions if design['interval'][0]<=v<=design['interval'][1]} and all(d['accepted'] for d in row['decisions']))
        check(prefix+'frozen_coefficients',row['frozen']=={pids[i]:w for i,w in enumerate(oracle['frozen'])})
        for field in ('released','numerator','denominator','aggregate','after','counts_after','bits'):
            check(prefix+field,row.get(field)==oracle[field])
        events=[e for e in p['events'] if e['round']==t];names=[e['event'] for e in events]
        frozen_ns=next(e['ns'] for e in events if e['event']=='WEIGHTS_FROZEN')
        for i,v in submissions:
            made=next(e for e in roles[f'worker_{i}']['events'] if e['round']==t and e['event']=='REPORT_CREATED')
            check(prefix+f'freeze_before_report_{i}',frozen_ns<made['ns'])
        if row['released']:
            selection=select_native(session['task'],t,[pids[i] for i in order],row['root'],design['anchors'][t],design['nonces'][t],design)
            check(prefix+'native_audit_selection',set(selection.selected_pids)==set(row['selected']))
            check(prefix+'receipt_before_publication',names.index('AGGREGATE_RECEIPT_VERIFIED')<names.index('PUBLISHED'))
            read=next(e for e in events if e['event']=='AGGREGATE_READ')
            check(prefix+'locked_source_and_weights',read['report_digests']==[d for _,d in row['lock']['reports']] and read['coefficients']==[row['frozen'][pid] for pid,_ in row['lock']['reports']])
        if selected:
            check(prefix+'publication_before_audit_update',names.index('PUBLISHED')<names.index('AUDIT_READ')<names.index('AUDIT_RECEIPT_VERIFIED')<names.index('FUTURE_STATE_UPDATED'))
            values=next(v['values'] for v in a['state']['selected_plaintexts'] if v['round']==t)
            check(prefix+'A_plaintext_same_locked_logical_reports',values==[design['reports_integer'][t][i] for i in selected])
            check(prefix+'P_no_plaintext_receipt',all(set(m['message'])=={'observations','signature'} for m in p['messages'] if m['direction']=='receive' and m['label']==f'audit_receipt_{t}'))
        state=oracle['after'];counts=oracle['counts_after']
    from protected_workload import REQUEST_FIELDS
    check('A_only_protocol_requests',all(set(m['message'])==REQUEST_FIELDS|{'signature','source_record'} for m in a['messages'] if m['direction']=='receive' and m['message']!={'stop':True}))
    check('independent_anchor_verification',sum(e['event']=='ANCHOR_SOURCE_VERIFIED' for e in a['events'])==sum(bool(row['selected']) for row in rows))
    check('P_explicit_state_no_individual_values',not {'selected_plaintexts','oracle','private_key','reports_integer'}&set(p['state']))
    sends=sum(w['actual_send_bytes'] for r in roles.values() for w in r['wire'] if w['direction']=='send')
    receives=sum(w['actual_receive_bytes'] for r in roles.values() for w in r['wire'] if w['direction']=='receive')
    check('frame_byte_conservation',sends==receives)
    return dict(passed=all(c['passed'] for c in checks),checks=checks,local_framed_send_bytes=sends,
        offline_oracle_seconds=time.perf_counter()-started,full_session_seconds=session['full_session_seconds'],
        key_initialization_seconds=session['key_initialization_seconds'])
