"""Windows resource-guarded measurement of the six-round protected Socket session."""

import gzip
import json
import math
import multiprocessing as mp
import os
from pathlib import Path
import queue
import socket
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

def save_new(path,record):
    """Exclusively save finite JSON evidence; propagate missing-parent or duplicate-output errors."""
    with Path(path).open('x',encoding='utf8') as stream:json.dump(record,stream,ensure_ascii=False,indent=2,allow_nan=False)


class BoundedSocket:
    """Delegate native socket operations while imposing the declared scale-session timeout."""
    def __init__(self,connection,timeout):
        """Keep the original connection and a finite configured timeout; do not alter payloads."""
        self.connection=connection;self.timeout=timeout
    def settimeout(self,seconds):
        """Extend the old role-local 90-second wait to the declared measurement deadline."""
        self.connection.settimeout(max(seconds,self.timeout))
    def __getattr__(self,name):
        """Forward unchanged native socket methods used by the protocol."""
        return getattr(self.connection,name)


def event_span(events,start,end,t):
    """Return a within-role monotonic wall span; missing or reversed boundaries fail."""
    left=[e['ns'] for e in events if e['round']==t and e['event']==start]
    right=[e['ns'] for e in events if e['round']==t and e['event']==end]
    if len(left)!=1 or len(right)!=1 or right[0]<left[0]:raise ValueError('Invalid event boundaries')
    return (right[0]-left[0])/1e9


def measured_role(role,args,ready,start_gate,timeout):
    """Run unchanged crypto roles after measured imports; preserve startup traceback and stage resources."""
    from windows_resources import resource_snapshot
    import traceback
    destination=Path(args[-2]);stage='target_entry'
    def record_stage(name):
        """Flush this role's actual counters before/after imports, retaining evidence on startup failure."""
        with (destination/(role+'_startup.jsonl')).open('a',encoding='utf8') as stream:
            stream.write(json.dumps({'stage':name,**resource_snapshot([os.getpid()])})+'\n')
    try:
        record_stage(stage)
        import protected_workload as native
        stage='module_loaded';record_stage(stage)
        native.crypto_dependencies()
        original_stamp=native.stamp;original_finish=native.finish_role
        def measured_stamp(events,name,round_index,**fields):
            """Add process CPU timestamps without changing native event order or messages."""
            original_stamp(events,name,round_index,process_cpu_ns=time.process_time_ns(),**fields)
        def measured_finish(name,destination,output,events,transcript,wire,error,state):
            """Retain native role evidence and actual role CPU/time boundaries."""
            state=dict(state);state['measurement']={'role_cpu_seconds':(time.process_time_ns()-cpu_start)/1e9,'role_entry_ns':entry,'role_finish_ns':time.perf_counter_ns()}
            original_finish(name,destination,output,events,transcript,wire,error,state)
        native.stamp=measured_stamp;native.finish_role=measured_finish
        entry=time.perf_counter_ns();cpu_start=time.process_time_ns();stage='ready';record_stage(stage)
        ready.put({'role':role,'pid':os.getpid(),'ready_ns':entry})
        if not start_gate.wait(timeout):raise TimeoutError('Controller readiness barrier expired')
        argv=list(args)
        if role.startswith('worker_'):argv[1]=BoundedSocket(argv[1],timeout);fn=native.worker_role
        elif role=='P':argv[0]=[BoundedSocket(c,timeout) for c in argv[0]];argv[1]=BoundedSocket(argv[1],timeout);fn=native.platform_role
        else:argv[0]=BoundedSocket(argv[0],timeout);fn=native.audit_role
        stage='online';fn(*argv);record_stage('role_returned')
    except BaseException:
        with (destination/(role+'_startup_failure.txt')).open('x',encoding='utf8') as stream:
            stream.write('stage='+stage+'\n'+traceback.format_exc())
        raise


def execute_measured(design,destination):
    """Measure real N+2 roles with startup reserves; preserve partial data and release only owned resources.

    Sequential readiness throttles process creation; all distinct roles still run concurrently online
    and persist for six rounds. Imports performed here and in roles remain inside measured boundaries.
    A resource guard aborts the session explicitly; no retry or partial-success conversion occurs.
    """
    from windows_resources import resource_snapshot,resource_stop_reason
    import traceback
    destination=Path(destination);destination.mkdir(exist_ok=False);save_new(destination/'design.json',design)
    started=time.perf_counter_ns();pids=[os.getpid()];samples=[];stop=threading.Event();over_limit=threading.Event();sample_errors=[]
    limits=design.get('resource_limits',{'minimum_available_physical_bytes':2*1024**3,'minimum_commit_headroom_bytes':3*1024**3,'next_role_reservation_bytes':64*1024**2,'maximum_tree_private_bytes':5*1024**3,'maximum_tree_working_set_bytes':6*1024**3})
    timeout=design['session_timeout_seconds'];deadline=time.monotonic()+timeout
    def sample_memory():
        """Persist simultaneous per-role WorkingSet/private commit and system headroom every 250 ms."""
        try:
            with (destination/'resource_samples.jsonl').open('x',encoding='utf8') as stream:
                while not stop.is_set():
                    row=resource_snapshot(tuple(pids));row['elapsed_seconds']=(row['ns']-started)/1e9
                    samples.append(row);stream.write(json.dumps(row)+'\n');stream.flush()
                    reason=resource_stop_reason(row['system'],limits)
                    if row['tree_private_usage_bytes']>limits['maximum_tree_private_bytes']:reason='tree_private_commit_limit'
                    if row['tree_working_set_bytes']>limits['maximum_tree_working_set_bytes']:reason='tree_working_set_limit'
                    if reason:sample_errors.append(reason);over_limit.set();break
                    stop.wait(.25)
        except Exception as exc:sample_errors.append(repr(exc));over_limit.set()
    before=resource_snapshot(pids);save_new(destination/'resources_before.json',before)
    monitor=threading.Thread(target=sample_memory,daemon=True);monitor.start()
    processes=[];pairs=[];output=ready=source_parent=source_child=None
    roles=[];ready_rows=[];terminated=[];source_events=[];failure=None;gate_ns=None;key_end=None;failure_snapshot=None
    try:
        reason=resource_stop_reason(before['system'],limits,limits['next_role_reservation_bytes'])
        if reason:raise MemoryError(reason)
        import protected_workload as native
        api=native.crypto_dependencies()
        from carat.crypto.signatures import sign
        from carat.protocol.anchors import AnchorMessage
        secret=api.PaillierBackend.generate_keypair(bits=design['paillier_bits']);worker_keys=[api.generate_keypair() for _ in range(design['workers'])]
        pkey=api.generate_keypair();akey=api.generate_keypair();source_key=api.generate_keypair();key_end=time.perf_counter_ns()
        names=['workers','rounds','q_y','interval','q_omega','omega_min','gamma','eta','initial_reputation','n_min','n_cap','q_audit','b_cap','method','tolerance']
        public={k:design[k] for k in names};public['pid_nonces']=[native.digest(['separate-pid-nonce',n]) for n in design['nonces']]
        ctx=mp.get_context('spawn');output=ctx.Queue();ready=ctx.Queue();gate=ctx.Event();source_parent,source_child=ctx.Pipe()
        pairs=[socket.socketpair() for _ in range(design['workers']+1)];task=design['name']
        specs=[(f'worker_{i}',(i,pairs[i][0],secret.public_key,worker_keys[i].private_key,[r[i] for r in design['reports_integer']],design['q_y'],tuple(design['interval']),str(destination),output)) for i in range(design['workers'])]
        specs += [('P',([pair[1] for pair in pairs[:-1]],pairs[-1][0],source_child,secret.public_key,[k.public_key for k in worker_keys],akey.public_key,pkey,source_key.public_key,public,task,str(destination),output)),('A',(pairs[-1][1],secret,akey.private_key,pkey.public_key,task,design['q_y'],design['tolerance'],source_key.public_key,str(destination),output))]
        for role,args in specs:
            reason=resource_stop_reason(resource_snapshot(pids)['system'],limits,limits['next_role_reservation_bytes'])
            if over_limit.is_set() or reason:raise MemoryError(reason or 'Resource monitor stopped startup')
            process=ctx.Process(name=role,target=measured_role,args=(role,args,ready,gate,timeout));process.start();processes.append(process);pids.append(process.pid)
            while len(ready_rows)<len(processes):
                if time.monotonic()>deadline or over_limit.is_set():raise TimeoutError('Startup deadline or resource reserve')
                try:ready_rows.append(ready.get(timeout=.1))
                except queue.Empty:
                    if any(p.exitcode not in (None,0) for p in processes):raise RuntimeError('Role failed before readiness: '+role)
        for pair in pairs:
            for connection in pair:connection.close()
        source_child.close()
        save_new(destination/'resources_ready.json',resource_snapshot(pids))
        gate_ns=time.perf_counter_ns();gate.set();source_open=True
        while len(roles)<len(processes):
            if time.monotonic()>deadline or over_limit.is_set():raise TimeoutError('Session deadline or resource reserve')
            if source_open and source_parent.poll():
                try:t=source_parent.recv()
                except EOFError:t=None
                if t is None:source_open=False
                else:
                    now=datetime.now(timezone.utc);anchor=AnchorMessage(task,t,design['anchors'][t],design['tolerance'],'local-fixture','fixed-round','external-fixture-source',b'',source_key.public_key,run_id=task,data_root='a-effect-fixed-input',valid_from=now-timedelta(minutes=1),expires_at=now+timedelta(minutes=10))
                    anchor=replace(anchor,signature=sign(anchor.canonical_bytes(),source_key.private_key));source_parent.send((anchor,design['nonces'][t]));source_events.append({'round':t,'ns':time.perf_counter_ns(),'anchor_record_hash':anchor.to_canonical_record()})
            try:roles.append(output.get(timeout=.05))
            except queue.Empty:
                if not any(p.is_alive() for p in processes):raise RuntimeError('Roles exited without complete output')
        for process in processes:process.join(5)
        if any(p.is_alive() or p.exitcode!=0 for p in processes):raise RuntimeError('Role did not exit cleanly')
        if any(r['error'] for r in roles):raise RuntimeError('Native role reported failure')
    except BaseException as exc:
        failure=f'{type(exc).__name__}: {exc}';failure_snapshot=resource_snapshot(pids)
        (destination/'controller_failure.txt').write_text(traceback.format_exc(),encoding='utf8')
    finally:
        for process in processes:
            if process.is_alive():terminated.append(process.pid);process.terminate();process.join(5)
        exit_codes=[p.exitcode for p in processes];exit_pids=[p.pid for p in processes]
        for pair in pairs:
            for connection in pair:connection.close()
        for connection in [source_parent,source_child]:
            if connection is not None:connection.close()
        for channel in [output,ready]:
            if channel is not None:
                if failure:channel.cancel_join_thread()
                channel.close()
                if not failure:channel.join_thread()
        stop.set();monitor.join(3)
        for process in processes:
            if not process.is_alive():process.close()
    ended=time.perf_counter_ns();after=resource_snapshot([os.getpid(),*exit_pids]);save_new(destination/'resources_after.json',after)
    record={'session':destination.name,'task':design['name'],'roles':roles,'exit_codes':exit_codes,'role_pids':exit_pids,'terminated':terminated,'source_events':source_events,'key_initialization_seconds':None if key_end is None else (key_end-started)/1e9,'full_session_seconds':(ended-started)/1e9,'started_ns':started,'finished_ns':ended,'key_end_ns':key_end,'gate_open_ns':gate_ns,'readiness':ready_rows,'startup_ready_seconds':None if gate_ns is None else (gate_ns-started)/1e9,'failure':failure,'failure_resources':failure_snapshot,'memory_sampling_errors':sample_errors,'sampled_tree_peak_bytes':max((r['tree_working_set_bytes'] for r in samples),default=before['tree_working_set_bytes']),'sampled_tree_private_peak_bytes':max((r['tree_private_usage_bytes'] for r in samples),default=before['tree_private_usage_bytes']),'remaining_role_pids':[p['pid'] for p in after['processes'][1:] if p['is_running']],'memory_scope':'250ms simultaneous current WorkingSet and PrivateUsage of controller plus explicit N+2 roles; separate system commit and physical counters; shared resident pages may be counted repeatedly'}
    save_new(destination/'session.json',record)
    # Preserve the old raw-sample schema for the existing independent arithmetic verifier.
    with gzip.open(destination/'memory_samples.json.gz','wt',encoding='utf8') as stream:json.dump([[r['elapsed_seconds'],r['tree_working_set_bytes'],[[p['pid'],p['working_set_bytes'] or 0] for p in r['processes']]] for r in samples],stream)
    if failure or sample_errors or record['remaining_role_pids']:raise RuntimeError(failure or sample_errors or 'Role process remained alive')
    return record


def verify_and_summarize(destination,design):
    """Apply original arithmetic/message replay and derive raw stage wall/CPU measurements from actual events."""
    from verify_session import check_protected_session
    checked=check_protected_session(destination,design);save_new(destination/'validation.json',checked)
    if not checked['passed']:raise ValueError('Protected session validation failed')
    s=json.loads((destination/'session.json').read_text());roles={r['role']:json.loads((destination/r['file']).read_text()) for r in s['roles']};p=roles['P'];a=roles['A'];rounds=[]
    for t in range(6):
        row=p['state']['rounds'][t];events=p['events'];w_events=[roles[f'worker_{i}']['events'] for i in range(design['workers'])]
        proof_wall=sum(event_span(ev,'INVITATION_RECEIVED','REPORT_CREATED',t) for ev in w_events)
        proof_cpu=sum((next(e['process_cpu_ns'] for e in ev if e['round']==t and e['event']=='REPORT_CREATED')-next(e['process_cpu_ns'] for e in ev if e['round']==t and e['event']=='INVITATION_RECEIVED'))/1e9 for ev in w_events)
        accepted=row['lock']['accepted_count'];audits=len(row['bits']);assert accepted==design['workers'] and audits==min(accepted,2,math.ceil(.67*accepted))
        audit_read=next(e for e in events if e['round']==t and e['event']=='AUDIT_READ');locked=dict(row['lock']['reports']);assert audit_read['report_digests']==[locked[pid] for pid in audit_read['selected']]
        rounds.append({'round':t,'accepted':accepted,'audits':audits,'online_wall_seconds':event_span(events,'WEIGHTS_FROZEN','FUTURE_STATE_UPDATED',t),'report_generation_sum_role_wall_seconds':proof_wall,'report_generation_sum_role_cpu_seconds':proof_cpu,'platform_verify_wall_seconds':sum(e['elapsed_ns'] for e in events if e['round']==t and e['event']=='REPORT_VERIFIED')/1e9,'platform_aggregate_wall_seconds':event_span(events,'AUDIT_SELECTED','AGGREGATE_READ',t),'auditor_decrypt_feedback_wall_seconds':sum(e['elapsed_ns'] for e in a['events'] if e['round']==t and e['event'] in ['AGGREGATE_DECRYPTED','SELECTED_REPORTS_AUDITED'])/1e9})
    result={'method':design['method'],'n':design['workers'],'completed_rounds':6,'accepted':sum(r['accepted'] for r in rounds),'audits':sum(r['audits'] for r in rounds),'full_session_seconds':s['full_session_seconds'],'initialization_ready_seconds':s['startup_ready_seconds'],'key_initialization_seconds':s['key_initialization_seconds'],'startup_after_keys_seconds':s['startup_ready_seconds']-s['key_initialization_seconds'],'online_wall_seconds':(next(e['ns'] for e in p['events'] if e['round']==5 and e['event']=='FUTURE_STATE_UPDATED')-next(e['ns'] for e in p['events'] if e['round']==0 and e['event']=='WEIGHTS_FROZEN'))/1e9,'local_framed_send_bytes':checked['local_framed_send_bytes'],'sampled_tree_peak_bytes':s['sampled_tree_peak_bytes'],'rounds':rounds,'role_cpu_seconds':{k:r['state']['measurement']['role_cpu_seconds'] for k,r in roles.items()}}
    save_new(destination/'cost.json',result);return result
