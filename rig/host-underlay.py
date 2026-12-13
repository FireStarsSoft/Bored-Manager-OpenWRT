#!/usr/bin/env python3
"""Offline plan or read-only preparation for the fixed scale host underlay.

No apply/restore phase exists. No guest command, network mutation, peer signal,
module or sysctl write is performed. A preparation is not acceptance evidence.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import sys
import time

from host_underlay import (MAX_BYTES, MAX_SECONDS, MAX_READ, MAX_STDERR, READ_SECONDS,
    MAX_LINKS, MAX_ADDRESSES, MAX_ROUTES, MAX_RULES, MAX_PPPOE, ReadCommands,
    creation_plan, decode, path_no_links, pinned_json, prepare, read_file,
    save_report, scale_profile, source_pins)
from rig_cases import RIG, load_profile
from rig_runner import target_lock, verify_target_lock


def recovery_reference(proof, pin, profile_pin):
    """Expose the existing recovery report's concrete fields, never infer freshness."""
    known = dict(case=proof.get('case'), complete=proof.get('complete'),
        inputsUnchanged=proof.get('inputsUnchanged'), target=proof.get('target'), ssh=proof.get('ssh'),
        profileSha256=proof.get('profileSha256'), backup=proof.get('backup'), forwarding=proof.get('forwarding'))
    matches = (known['case'] == 'manual-lab-mapping-recovery' and known['complete'] is True
        and known['inputsUnchanged'] is True and known['target'] == 'bm-scale-s500'
        and known['ssh'] == '127.0.0.1:2222' and known['profileSha256'] == profile_pin['sha256'])
    return dict(input=pin, knownFields=known, existingReportIdentityMatches=matches,
        currentRecoveryVerified=False, mutationEligible=False,
        missingRequirements=['current host boot/reference VM identity/guest boot assertion',
            'separate current root console and verified config/stopped-image backup checks',
            'reviewed mutation/restore implementation (not present)'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', choices=['plan', 'prepare'], required=True)
    for name in ('profile', 'creation-proof', 'creation-sha256', 'out'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--recovery-proof'); parser.add_argument('--recovery-sha256')
    args = parser.parse_args(argv)
    if bool(args.recovery_proof) != bool(args.recovery_sha256): parser.error('pin both recovery proof and SHA256')
    if args.phase == 'prepare' and (sys.platform != 'linux' or os.geteuid() != 0):
        parser.error('read-only prepare requires Linux root on the owned WSL host')
    profile_body, profile_pin = read_file(args.profile, 1024**2)
    if not isinstance(decode(profile_body), dict) or decode(profile_body).get('role') != 'scale':
        parser.error('isolated scale profile only')
    profile = load_profile(profile_pin['path']); scale_profile(profile)
    proof, creation_pin = pinned_json(args.creation_proof, args.creation_sha256)
    plan = creation_plan(proof, profile)
    recovery = None; recovery_pin = None
    if args.recovery_proof:
        recovery, recovery_pin = pinned_json(args.recovery_proof, args.recovery_sha256)
        if not isinstance(recovery, dict): parser.error('recovery report object required')
    out = path_no_links(args.out)
    if out.is_relative_to(RIG.parent): parser.error('new evidence directory outside public source required')
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = dict(schema=1, phase=args.phase, complete=False, acceptance=False, diagnosticOnly=True,
        state='running', startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        target=dict(name='bm-scale-s500', role='scale', host='127.0.0.1', port=2222),
        mutationImplemented=False, mutationEligible=False, writeAttempted=False,
        inputs=dict(profile=profile_pin, creation=creation_pin), toolHashes=source_pins(), plan=plan,
        limits=dict(maxReportBytes=MAX_BYTES, maxArtifactBytes=MAX_BYTES, maxPhaseSeconds=MAX_SECONDS,
            maxReadBytes=MAX_READ, maxStderrBytes=MAX_STDERR, perReadSeconds=READ_SECONDS,
            maxLinks=MAX_LINKS, maxAddresses=MAX_ADDRESSES, maxRoutesPerFamily=MAX_ROUTES,
            maxRulesPerFamily=MAX_RULES, maxPppoeRows=MAX_PPPOE),
        scope='read-only exact historical lab underlay; no guest commands or host networking changes')
    if recovery_pin:
        report['inputs']['recovery'] = recovery_pin
        report['recoveryReference'] = recovery_reference(recovery, recovery_pin, profile_pin)
    else:
        report['recoveryReference'] = dict(provided=False, currentRecoveryVerified=False,
            mutationEligible=False, missingRequirements=['pinned closed current manual-lab-mapping-recovery result',
                'separate root console/config/stopped-image backup verification', 'mutation implementation'])
    reader = None; started = time.monotonic()
    def save(): save_report(out/'result.json', report)
    save()
    try:
        if args.phase == 'prepare':
            # Same kernel lock as all scale controllers; never bypass a live owner.
            lock_path = path_no_links(pathlib.Path(profile['rigRoot'])/'work/bm-test.lock')
            if lock_path.exists(): read_file(lock_path, 4096)
            with target_lock(profile) as descriptor:
                verify_target_lock(profile, descriptor)
                reader = ReadCommands(out)
                try:
                    report['preparation'] = prepare(plan, profile, reader)
                    report['complete'] = True
                finally:
                    # Reap the owned reader before releasing the controller lock.
                    try:
                        report['childCleanupBeforeUnlock'] = reader.close()
                        if not report['childCleanupBeforeUnlock']['stopped']: report['complete'] = False
                    except BaseException as error:
                        report['complete'] = False
                        report['cleanupErrorBeforeUnlock'] = type(error).__name__+': '+str(error)[:512]
        else: report['complete'] = True
    except (Exception, KeyboardInterrupt) as error:
        report['complete'] = False
        report['error'] = type(error).__name__+': '+str(error)[:2048]
    finally:
        if reader is not None:
            report['reads'] = reader.records; report['inventoryTools'] = reader.tools
            report['artifactBytes'] = reader.bytes
            try:
                report['childCleanup'] = reader.close()
                if not report['childCleanup']['stopped']:
                    report['complete'] = False; report['cleanupError'] = 'owned read child cleanup pending'
            except BaseException as error:
                report['complete'] = False; report['cleanupError'] = type(error).__name__+': '+str(error)[:512]
        try:
            report['inputsUnchanged'] = all(read_file(pin['path'])[1] == pin for pin in report['inputs'].values())
            report['sourceUnchanged'] = report['toolHashes'] == source_pins()
        except Exception as error:
            report['inputsUnchanged'] = report['sourceUnchanged'] = False
            report['provenanceError'] = type(error).__name__+': '+str(error)[:512]
        report['complete'] = report['complete'] and report['inputsUnchanged'] and report['sourceUnchanged']
        if report.get('cleanupErrorBeforeUnlock'): report['complete'] = False
        report['state'] = 'closed'; report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        report['elapsedSeconds'] = time.monotonic()-started
        save()
    print(json.dumps({key:report.get(key) for key in ('phase', 'complete', 'mutationEligible', 'error', 'cleanupError')}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
