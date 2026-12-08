"""Execute the new fixed A-effect workload without altering the accepted old P/A connector.

Reuses real Paillier, proof/admission, credential, receipt and socket components.
The platform owns no fixture reports/evaluator truth; workers receive only their
own temporal vectors. Local sockets are not production confidential channels.
"""
from __future__ import annotations
import copy
import hashlib
import json
import multiprocessing as mp
from pathlib import Path
import queue
import secrets
import socket
import sys
import time
from dataclasses import asdict, replace
from datetime import datetime,timedelta,timezone
from socket_frames import crypto_dependencies
from session_wiring import (report_wire, decode_report, stamp, send, receive,
                            finish_role, bind_fresh_aggregate, fingerprint)
from audit_reference import lock_root, digest, checked_anchor, audit_bit


REQUEST_FIELDS = {'task_id','round_id','phase','root','denominator','encrypted_sum',
                  'encrypted_sum_sha256','batch','batch_hash','anchor','selection_nonce','source_record'}


def canonical(value):
    """Encode bounded JSON structures deterministically for context signatures and hashes."""
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def request_body(request):
    """Validate the public schema and bind every permitted request field, excluding its signature."""
    if set(request) not in (REQUEST_FIELDS, REQUEST_FIELDS | {'signature'}):
        raise ValueError('Unexpected request fields')
    return b'VIRA-PA-COMPLETE-REQUEST\0'+canonical({k:request[k] for k in sorted(REQUEST_FIELDS)})


def validate_request(request, task, round_index, phase, platform_key):
    """Reject context/replay, malformed bytes or signatures before A decrypts anything."""
    if (request.get('task_id'),request.get('round_id'),request.get('phase')) != (task,round_index,phase):
        raise ValueError('Request context/replay mismatch')
    body=request_body(request)
    api=crypto_dependencies()
    if not api.verify(body,bytes.fromhex(request['signature']),platform_key):
        raise ValueError('Request signature mismatch')
    if not isinstance(request['batch'],list) or len(request['batch'])>2:
        raise ValueError('Invalid bounded batch')
    if hashlib.sha256(canonical(request['batch'])).hexdigest()!=request['batch_hash']:
        raise ValueError('Audit batch hash mismatch')
    if phase=='aggregate':
        if request['batch'] or type(request['denominator']) is not int or request['denominator']<=0:
            raise ValueError('Aggregate schema mismatch')
        if hashlib.sha256(bytes.fromhex(request['encrypted_sum'])).hexdigest()!=request['encrypted_sum_sha256']:
            raise ValueError('Aggregate ciphertext hash mismatch')
    elif request['encrypted_sum'] is not None or request['encrypted_sum_sha256'] is not None:
        raise ValueError('Audit request carries an aggregate ciphertext')


def receipt_body(request, receipt):
    """Bind the exact signed request and returned phase result; no signature authenticates a different batch."""
    return b'VIRA-PA-COMPLETE-RECEIPT\0'+hashlib.sha256(request_body(request)).digest()+canonical(receipt)



def encode_anchor(anchor):
    """Encode all existing AnchorMessage fields for JSON transport without changing signature bytes."""
    result=asdict(anchor)
    for name in ('signature','signing_public_key'):result[name]=result[name].hex()
    for name in ('valid_from','expires_at'):result[name]=result[name].isoformat() if result[name] is not None else None
    return result


def verify_anchor_source(request,task,round_index,tolerance,source_key):
    """Independently authenticate the full existing source record before A decrypts selected reports.

    The trusted key and frozen tolerance are role arguments, never taken from the request.
    Missing, malformed, expired or mismatched records raise ValueError; no observations are returned.
    """
    from carat.protocol.anchors import AnchorMessage,AnchorManager
    from carat.core.types import AnchorStatus
    record=request.get('source_record')
    if not isinstance(record,dict):raise ValueError('Complete source record required')
    try:
        fields=dict(record)
        for name in ('signature','signing_public_key'):fields[name]=bytes.fromhex(fields[name])
        for name in ('valid_from','expires_at'):fields[name]=datetime.fromisoformat(fields[name]) if fields[name] is not None else None
        anchor=AnchorMessage(**fields)
        state=AnchorManager(task,round_index,source_key,run_id=task,data_root='a-effect-fixed-input').process_anchor(anchor)
        if state.status!=AnchorStatus.VALID_ANCHOR:raise ValueError('Invalid audit source record')
        value=checked_anchor(anchor.a_t,anchor.delta_t,tolerance)
        if value!=request.get('anchor'):raise ValueError('Source/scalar mismatch')
        return value
    except (KeyError,TypeError,OverflowError) as error:raise ValueError('Malformed source record') from error


def worker_role(index,connection,public_key,signing_key,own_reports,scale,interval,destination,output):
    """Submit this worker's fixed temporal inputs through real signed proof admission.

    Absence sends an empty report list; no artificial anomalies are added to the
    selected quality trajectory. The separate unit fixtures cover refusals.
    """
    wire,transcript,events=[],[],[];error=None;state={}
    try:
        api=crypto_dependencies();backend=api.PaillierBackend(public_key)
        provider=api.CiphertextBoundRangeProofPrototype(backend);connection.settimeout(90)
        for t,value in enumerate(own_reports):
            invitation=receive(connection,wire,transcript,f'invitation_{t}')
            stamp(events,'INVITATION_RECEIVED',t);candidates=[]
            if value is not None:
                report=api.create_signed_encrypted_report(provider,signing_key,value,interval,
                    pid=invitation['pid'],**invitation['context'])
                stamp(events,'REPORT_CREATED',t,report_digest=report.report_digest,canonical_integer=value)
                candidates=[report_wire(report)]
            send(connection,{'credential':invitation['credential'],'reports':candidates},wire,transcript,f'submission_{t}')
            receive(connection,wire,transcript,f'lock_notice_{t}')
            send(connection,{'reports':[]},wire,transcript,f'late_submission_{t}')
        state={'paillier_private_key_present':backend.private_key is not None,'owns_only_worker_vector':True}
    except Exception as failure: error=f'{type(failure).__name__}: {failure}'
    finally:
        connection.close();finish_role(f'worker_{index}',destination,output,events,transcript,wire,error,state)


def platform_role(connections, audit_connection, source_connection, public_key, worker_keys,
                  audit_key, platform_keys, source_key, config, task, destination, output):
    """Execute the study-specific workload with native A weights and independent per-method state.

    This connector preserves the old frozen experiment and corrects its simplified
    lock commitment and missing frozen-tolerance guard for the present version.

    Arguments exclude report values/oracle. Only the public Paillier key is supplied.
    Audit plaintexts are never returned; in-memory reputation persists for this session.
    Credentials use the existing signed platform registry; receipt signatures bind exact
    requests through the already-existing complete-view helpers.
    """
    wire, transcript, events, rounds = [], [], [], []
    error = None
    state = {}
    try:
        api = crypto_dependencies(); backend = api.PaillierBackend(public_key)
        from carat.crypto.signatures import sign
        from carat.core.reputation import ReputationManager
        from carat.core.weights import integer_weight
        from carat.protocol.pseudonym import PseudonymManager
        from carat.protocol.anchors import AnchorManager
        from carat.protocol.selection import AuditSelector
        reputation = ReputationManager(config['eta'], config['initial_reputation'])
        registry = PseudonymManager(task, platform_keys, run_id=task, data_root='a-effect-fixed-input')
        for connection in [*connections, audit_connection]: connection.settimeout(90)
        if config['n_cap'] * config['q_omega'] * max(map(abs, config['interval'])) >= public_key.n//2:
            raise ValueError('No-wrap prerequisite failed')
        stamp(events, 'PREREQUISITES_VERIFIED', -1, private_key_present=backend.private_key is not None)
        for t in range(config['rounds']):
            before = [reputation.get_reputation(i) for i in range(config['workers'])]
            counts_before = [reputation.get_audit_count(i) for i in range(config['workers'])]
            context = {'run_id':task,'task_id':task,'round_id':t,'q_y':config['q_y'],
                       'interval_version':'fixed-development-0-100'}
            pid_by_worker = {i: registry.generate_pid(i, t, nonce=config['pid_nonces'][t]+'-'+str(i)) for i in range(config['workers'])}
            credential_by_pid = {pid: registry.create_credential(i, t, pid) for i,pid in pid_by_worker.items()}
            frozen = {pid: integer_weight(before[i] if config['method']=='A-History' else config['initial_reputation'], config['q_omega'], config['omega_min'], config['gamma'])
                      for i,pid in pid_by_worker.items()}
            stamp(events, 'WEIGHTS_FROZEN', t, weights=frozen, reputation=before, audit_counts=counts_before)
            for i, connection in enumerate(connections):
                credential = credential_by_pid[pid_by_worker[i]]
                credential_wire = {'canonical_hex':credential.canonical_bytes().hex(),'signature':credential.signature.hex()}
                send(connection, {'pid':pid_by_worker[i],'context':context,'credential':credential_wire},
                     wire, transcript, f'invitation_{t}_{i}')
            admission = api.ProtectedReportAdmission(api.CiphertextBoundRangeProofPrototype(backend),
                tuple(config['interval']), context, {pid_by_worker[i]:key for i,key in enumerate(worker_keys)})
            accepted = {}; decisions = []
            for i, connection in enumerate(connections):
                message = receive(connection, wire, transcript, f'submission_{t}_{i}')
                credential = credential_by_pid[pid_by_worker[i]]
                expected_credential = {'canonical_hex':credential.canonical_bytes().hex(),'signature':credential.signature.hex()}
                credential_ok = (message['credential'] == expected_credential and
                    credential.verify_signature(platform_keys.public_key) and not credential.is_expired() and
                    registry.is_pid_unique_in_round(credential.pid, t))
                for wire_report in message['reports']:
                    begin = time.perf_counter_ns()
                    try:
                        report = decode_report(wire_report)
                    except (TypeError, ValueError, KeyError) as failure:
                        decisions.append({'worker':i,'accepted':False,'reason':'REPORT_SCHEMA','detail':str(failure)})
                        continue
                    if not credential_ok or report.pid != credential.pid:
                        decisions.append({'worker':i,'accepted':False,'reason':'CREDENTIAL_CONTEXT'})
                        continue
                    outcome = admission.verify_batch([report])
                    decision = asdict(outcome.results[0]); decision['worker']=i
                    decisions.append(decision)
                    if decision['accepted']: accepted[report.pid] = report
                    stamp(events, 'REPORT_VERIFIED', t, elapsed_ns=time.perf_counter_ns()-begin, **decision)
            # Copy one logical immutable report per PID; all future reads use this table.
            locked = tuple(sorted(accepted.values(), key=lambda r:r.pid))[:config['n_cap']]
            lock = {'task_id':task,'round':t,'reports':[(r.pid,r.report_digest) for r in locked],
                    'weights':{r.pid:frozen[r.pid] for r in locked}}
            root = lock_root(task,t,[(r.pid, digest({'domain':'VIRA-REPORT-REC', 'report':report_wire(r), 'credential':credential_by_pid[r.pid].canonical_bytes().hex(), 'credential_signature':credential_by_pid[r.pid].signature.hex()}), frozen[r.pid]) for r in locked])
            lock.update(root=root, accepted_count=len(locked), cap_rule='ascending-pid')
            lock_signature = sign(canonical(lock), platform_keys.private_key).hex()
            stamp(events, 'REPORTS_LOCKED', t, lock=lock, root=root, signature=lock_signature)
            for i, connection in enumerate(connections):
                send(connection, {'locked':True,'root':root}, wire, transcript, f'lock_notice_{t}_{i}')
                late = receive(connection, wire, transcript, f'late_submission_{t}_{i}')
                for message in late['reports']:
                    decisions.append({'worker':i,'accepted':False,'reason':'ROUND_LOCKED'})
                    stamp(events, 'LATE_REPORT_REJECTED', t, reason='ROUND_LOCKED', submitted=fingerprint(message))
            row = {'round':t,'before':before,'counts_before':counts_before,'pid_by_worker':pid_by_worker,
                   'frozen':frozen,'lock':lock,'root':root,'decisions':decisions,'selected':[], 'bits':[]}
            if len(locked) < config['n_min']:
                stamp(events, 'INCOMPLETE_NO_RELEASE', t)
                row.update(released=False,after=before,counts_after=counts_before)
                rounds.append(row)
                continue
            source_connection.send(t)
            anchor, beacon = source_connection.recv()
            manager = AnchorManager(task,t,source_key,run_id=task,data_root='a-effect-fixed-input')
            anchor_state = manager.process_anchor(anchor)
            try:
                checked_anchor(anchor.a_t,anchor.delta_t,config['tolerance'])
            except ValueError:
                # Failed anchor verification disables observations, not otherwise legal publication.
                from carat.protocol.anchors import AnchorStateRecord
                from carat.core.types import AnchorStatus
                anchor_state = AnchorStateRecord(task,t,AnchorStatus.VERIFICATION_FAILED,
                    received_message_hash=fingerprint(anchor.canonical_bytes().hex()))
            stamp(events,'ANCHOR_FINALIZED',t,status=anchor_state.status.value,record_hash=anchor_state.record_hash,
                  source_message_hex=anchor.canonical_bytes().hex(),source_signature=anchor.signature.hex(),anchor_value=anchor.a_t,beacon=beacon)
            selection = AuditSelector(task,t,config['q_audit'],config['b_cap']).select(
                [r.pid for r in locked],root,anchor_state,beacon)
            stamp(events,'AUDIT_SELECTED',t,pids=list(selection.selected_pids),seed=selection.audit_seed)
            terms = [backend.scalar_mul(backend.deserialize(r.ciphertext),frozen[r.pid]) for r in locked]
            encrypted = terms[0]
            for term in terms[1:]: encrypted = backend.add(encrypted,term)
            denominator = sum(frozen[r.pid] for r in locked)
            common = {'task_id':task,'round_id':t,'root':root,'denominator':denominator,'selection_nonce':selection.audit_seed}
            request = bind_fresh_aggregate({**common,'phase':'aggregate','encrypted_sum':backend.serialize(encrypted).hex(),
                'batch':[],'batch_hash':fingerprint([]),'anchor':None,'source_record':None},backend)
            request['signature'] = sign(request_body(request),platform_keys.private_key).hex()
            stamp(events,'AGGREGATE_READ',t,report_digests=[r.report_digest for r in locked],coefficients=[frozen[r.pid] for r in locked])
            send(audit_connection,request,wire,transcript,f'aggregate_request_{t}')
            response = receive(audit_connection,wire,transcript,f'aggregate_receipt_{t}')
            unsigned = dict(response); signature = unsigned.pop('signature')
            if set(unsigned)!={'numerator','aggregate'} or not api.verify(receipt_body(request,unsigned),bytes.fromhex(signature),audit_key):
                raise ValueError('Aggregate receipt verification failed')
            if unsigned['aggregate'] != unsigned['numerator']/(config['q_y']*denominator):
                raise ValueError('Aggregate receipt arithmetic mismatch')
            stamp(events,'AGGREGATE_RECEIPT_VERIFIED',t)
            stamp(events,'PUBLISHED',t,aggregate=unsigned['aggregate'])
            row.update(released=True,numerator=unsigned['numerator'],denominator=denominator,aggregate=unsigned['aggregate'])
            selected = list(selection.selected_pids); secrets.SystemRandom().shuffle(selected)
            bits = []
            if selected:
                locked_by_pid = {r.pid:r for r in locked}
                batch = [backend.serialize(backend.rerandomize(backend.deserialize(locked_by_pid[pid].ciphertext))).hex() for pid in selected]
                request = {**common,'phase':'audit','encrypted_sum':None,'encrypted_sum_sha256':None,
                    'batch':batch,'batch_hash':fingerprint(batch),'anchor':anchor_state.anchor_value,'source_record':encode_anchor(anchor)}
                request['signature'] = sign(request_body(request),platform_keys.private_key).hex()
                stamp(events,'AUDIT_READ',t,selected=selected,report_digests=[locked_by_pid[pid].report_digest for pid in selected])
                send(audit_connection,request,wire,transcript,f'audit_request_{t}')
                response = receive(audit_connection,wire,transcript,f'audit_receipt_{t}')
                unsigned = dict(response); signature = unsigned.pop('signature')
                if set(unsigned)!={'observations'} or not api.verify(receipt_body(request,unsigned),bytes.fromhex(signature),audit_key):
                    raise ValueError('Audit receipt verification failed')
                bits = unsigned['observations']
                if len(bits)!=len(selected) or any(type(bit)is not int or bit not in (0,1) for bit in bits):
                    raise ValueError('Invalid audit bits')
                stamp(events,'AUDIT_RECEIPT_VERIFIED',t,bits=bits)
                for pid,bit in zip(selected,bits): reputation.update_audited(registry.map_pid_to_worker(pid),bit)
                stamp(events,'FUTURE_STATE_UPDATED',t)
            else: stamp(events,'NO_AUDIT_OBSERVATION',t)
            row.update(selected=selected,bits=bits,after=[reputation.get_reputation(i) for i in range(config['workers'])],
                       counts_after=[reputation.get_audit_count(i) for i in range(config['workers'])])
            rounds.append(row)
        send(audit_connection,{'stop':True},wire,transcript,'stop')
        source_connection.send(None)
        state = {'rounds':rounds,'paillier_private_key_present':backend.private_key is not None,
                 'reputation':[reputation.get_reputation(i) for i in range(config['workers'])],
                 'audit_counts':[reputation.get_audit_count(i) for i in range(config['workers'])],
                 'argument_config':config,'backend_module':type(backend).__module__}
    except Exception as failure:
        error=f'{type(failure).__name__}: {failure}';state={'rounds':rounds}
    finally:
        for connection in [*connections,audit_connection,source_connection]: connection.close()
        finish_role('P',destination,output,events,transcript,wire,error,state)


def audit_role(connection, backend, signing_key, platform_key, task, scale, tolerance, source_key, destination, output):
    """Receive only authenticated aggregates or selected ciphertexts; return aggregate or bits.

    Selected plaintexts remain A-local evidence. No worker credential, identity map,
    report proof, external oracle or entire accepted-report table is supplied.
    """
    wire, transcript, events = [], [], []
    error=None; selected_plaintexts=[]; processed=set(); aggregate_rounds=set()
    try:
        crypto_dependencies()
        from carat.crypto.signatures import sign
        connection.settimeout(90)
        while True:
            request=receive(connection,wire,transcript,'P_request')
            if request=={'stop':True}: break
            t=request['round_id'];phase=request['phase'];key=(t,phase)
            if key in processed or phase not in ('aggregate','audit'): raise ValueError('Repeated or unknown phase')
            if phase=='audit' and t not in aggregate_rounds: raise ValueError('Audit precedes aggregate')
            validate_request(request,task,t,phase,platform_key)
            begin=time.perf_counter_ns()
            if phase=='aggregate':
                numerator=backend.signed_decode(backend.decrypt_residue(backend.deserialize(bytes.fromhex(request['encrypted_sum']))))
                result={'numerator':numerator,'aggregate':numerator/(scale*request['denominator'])}
                aggregate_rounds.add(t)
            else:
                verify_anchor_source(request,task,t,tolerance,source_key)
                stamp(events,'ANCHOR_SOURCE_VERIFIED',t,source_record_hash=fingerprint(request['source_record']))
                values=[backend.signed_decode(backend.decrypt_residue(backend.deserialize(bytes.fromhex(c)))) for c in request['batch']]
                selected_plaintexts.append({'round':t,'values':values})
                result={'observations':[audit_bit(x,request['anchor'],scale,tolerance) for x in values]}
            processed.add(key)
            response={**result,'signature':sign(receipt_body(request,result),signing_key).hex()}
            stamp(events,'AGGREGATE_DECRYPTED' if phase=='aggregate' else 'SELECTED_REPORTS_AUDITED',t,elapsed_ns=time.perf_counter_ns()-begin)
            send(connection,response,wire,transcript,f'{phase}_receipt_{t}')
    except Exception as failure: error=f'{type(failure).__name__}: {failure}'
    finally:
        connection.close()
        finish_role('A',destination,output,events,transcript,wire,error,
                    {'selected_plaintexts':selected_plaintexts,'paillier_private_key_present':backend.private_key is not None},)


def execute_session(design, destination, session_name):
    """Run the fixed invited-worker cohort plus P and A as isolated spawned roles with a bounded external source/controller and preserve every result.

    Creates a fresh output directory and keys; rejects overwrite. Controller holds
    fixtures and source signing key, passes no plaintext oracle to P/A. Full wall
    time includes initialization/process startup/evidence writes; online P event
    span excludes these and the later independent reference checks.
    """
    destination=Path(destination);destination.mkdir(exist_ok=False)
    started=time.perf_counter_ns();api=crypto_dependencies()
    from carat.crypto.signatures import sign
    from carat.protocol.anchors import AnchorMessage
    secret=api.PaillierBackend.generate_keypair(bits=design['paillier_bits'])
    worker_keys=[api.generate_keypair() for _ in range(design['workers'])]
    pkey=api.generate_keypair();akey=api.generate_keypair();source_key=api.generate_keypair()
    keygen_end=time.perf_counter_ns()
    public_names=['workers','rounds','q_y','interval','q_omega','omega_min','gamma','eta','initial_reputation','n_min','n_cap','q_audit','b_cap','method','tolerance']
    public_config={k:design[k] for k in public_names}
    public_config['pid_nonces']=[digest(['separate-pid-nonce',n]) for n in design['nonces']]
    ctx=mp.get_context('spawn');output=ctx.Queue();source_parent,source_child=ctx.Pipe()
    pairs=[socket.socketpair() for _ in range(design['workers']+1)]
    task=design['name']
    processes=[ctx.Process(target=worker_role,args=(i,pairs[i][0],secret.public_key,worker_keys[i].private_key,
        [r[i] for r in design['reports_integer']],design['q_y'],tuple(design['interval']),str(destination),output)) for i in range(design['workers'])]
    processes += [ctx.Process(target=platform_role,args=([pair[1] for pair in pairs[:-1]],pairs[-1][0],source_child,
        secret.public_key,[k.public_key for k in worker_keys],akey.public_key,pkey,source_key.public_key,
        public_config,task,str(destination),output)),
        ctx.Process(target=audit_role,args=(pairs[-1][1],secret,akey.private_key,pkey.public_key,task,
            design['q_y'],design['tolerance'],source_key.public_key,str(destination),output))]
    roles=[];terminated=[];source_events=[]
    try:
        for process in processes: process.start()
        for pair in pairs:
            for connection in pair: connection.close()
        source_child.close()
        deadline=time.monotonic()+design['session_timeout_seconds']
        source_open=True
        while len(roles)<len(processes) and time.monotonic()<deadline:
            if source_open and source_parent.poll():
                try: t=source_parent.recv()
                except EOFError: t=None
                if t is None: source_open=False
                else:
                    now=datetime.now(timezone.utc)
                    anchor=AnchorMessage(task,t,design['anchors'][t],
                        design['tolerance'],'local-fixture','fixed-round','external-fixture-source',b'',source_key.public_key,
                        run_id=task,data_root='a-effect-fixed-input',valid_from=now-timedelta(minutes=1),expires_at=now+timedelta(minutes=10))
                    anchor=replace(anchor,signature=sign(anchor.canonical_bytes(),source_key.private_key))
                    source_parent.send((anchor,design['nonces'][t]))
                    source_events.append({'round':t,'ns':time.perf_counter_ns(),'anchor_record_hash':anchor.to_canonical_record()})
            try: roles.append(output.get(timeout=.05))
            except queue.Empty:
                if not any(p.is_alive() for p in processes): break
        for process in processes:
            process.join(timeout=2)
            if process.is_alive(): terminated.append(process.pid);process.terminate();process.join(3)
    finally:
        for process in processes:
            if process.is_alive(): process.terminate();process.join(3)
        source_parent.close()
    record={'session':session_name,'task':task,'roles':roles,'exit_codes':[p.exitcode for p in processes],
            'terminated':terminated,'source_events':source_events,'key_initialization_seconds':(keygen_end-started)/1e9,
            'full_session_seconds':(time.perf_counter_ns()-started)/1e9}
    with (destination/'session.json').open('x',encoding='utf-8') as handle: json.dump(record,handle,indent=2)
    return record
