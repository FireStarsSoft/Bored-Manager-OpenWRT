"""Opt-in topology phase limits. Inactive consumers keep their original timeouts.

These are selected test-resource policies, not measured durations, product pass
budgets or a promise that every allowed operation fits. No signal timer is used.
"""
import contextvars
import json
import math
import time

_ACTIVE = contextvars.ContextVar('topology_operation_phase', default=None)
FLOW_BATCH_RESERVE_SECONDS = 1800  # Selected admission policy, not a preemptive flow timer.


def command_timeout(original):
    phase = _ACTIVE.get()
    return original if phase is None else min(original, phase.remaining())


class Phase:
    def __init__(self, name, seconds, *, clock=None):
        if name not in ('prepare', 'post-measurement', 'restore') or type(seconds) is not int or not 1 <= seconds <= 21600:
            raise ValueError('finite explicit topology phase policy')
        self.clock = time.monotonic if clock is None else clock
        self.name, self.seconds = name, seconds
        self.started = self.clock()
        self.deadline = self.started + seconds
        self.token = None
        self.row = dict(name=name, policySeconds=seconds, startedMonotonic=self.started,
                        deadlineMonotonic=self.deadline, complete=False,
                        policyKind='selected refusal limit; not calibrated duration or acceptance')

    def remaining(self):
        left = self.deadline - self.clock()
        if not math.isfinite(left) or left <= 0:
            raise TimeoutError('topology '+self.name+' phase expired; no further commands')
        return left

    def admit(self, seconds):
        if type(seconds) not in (int, float) or seconds <= 0 or self.remaining() < seconds:
            raise TimeoutError('topology '+self.name+' phase lacks whole operation reserve')

    def __enter__(self):
        if self.token is not None or _ACTIVE.get() is not None:
            raise ValueError('topology phases cannot nest or reenter')
        self.token = _ACTIVE.set(self)
        return self

    def close(self, success=False):
        try:
            if success:
                self.remaining()
                self.row['complete'] = True
        finally:
            self.row['finishedMonotonic'] = self.clock()
            if self.token is not None:
                _ACTIVE.reset(self.token)
                self.token = None

    def __exit__(self, kind, error, traceback):
        self.close(success=kind is None)


def measurement(value):
    if type(value) is not dict or set(value) != {'mode', 'samples', 'intervalSeconds', 'minimumPasses'}:
        raise ValueError('exact topology measurement request')
    mode, samples, interval, minimum = (value[k] for k in ('mode', 'samples', 'intervalSeconds', 'minimumPasses'))
    if mode not in ('strict', 'setup-diagnostic') or any(type(v) is not int for v in (samples, interval, minimum)):
        raise ValueError('typed topology measurement mode/counts')
    if not 20 <= samples <= 120 or not 1 <= interval <= 60 or not 0 <= minimum < samples:
        raise ValueError('bounded topology measurement counts')
    if mode == 'strict' and minimum != 100 or mode == 'setup-diagnostic' and minimum != 0:
        raise ValueError('strict requires minimum100; setup diagnostic requires minimum0')
    return dict(value)


def lifecycle_budget(variant, value):
    selected = measurement(value)
    if variant not in ('multi', 'mixed'):
        raise ValueError('exact supported topology variant')
    dhcp = (500, 500) if variant == 'multi' else (600, 200)
    # Existing finite original leaf caps plus explicit local fixture policies.
    # The retained public reference owner bounds preparation through inverse.
    reference = dict(fixturePrepare=180, hostEnable=180, oracle=1800,
                     inverse=185, closing=20)
    reference_total = sum(reference.values())
    prepare = dict(originalReference=reference_total, initialStatePolicy=180,
                   candidatePPP=480, candidateDHCP=sum(n*3+120 for n in dhcp),
                   publicationReadiness=180, candidateHOSTOpening=1800,
                   clientCreationPolicy=1800, candidateFlowsPolicy=FLOW_BATCH_RESERVE_SECONDS,
                   consoleKitAndGuardPolicy=360)
    post = dict(candidateFlowsPolicy=FLOW_BATCH_RESERVE_SECONDS, finalStatePolicy=180, guardAndPublicationPolicy=120)
    restore = dict(candidateHOSTClosing=1800, clientRemovalPolicy=1800,
                   hostTopologyRestorePolicy=180, originalPPP=480,
                   originalRenewalPolicy=1800, restoredState=180,
                   originalReference=reference_total, finalStatePolicy=180,
                   sourceAndOwnedClosingPolicy=120, watchdogDisarm=10)
    collector = selected['samples']*(selected['intervalSeconds']+3)+60
    measured = dict(before=180, collector=collector, after=180, failureEvidence=120)
    phases = dict(prepare=sum(prepare.values()), postMeasurement=sum(post.values()), restore=sum(restore.values()))
    if any(not 1 <= v <= 21600 for v in phases.values()):
        raise ValueError('finite phase policy maximum')
    whole = sum(phases.values())+sum(measured.values())+120
    return dict(schema=1, measurement=selected, reference=reference, prepare=prepare,
                postMeasurement=post, restore=restore, measurementPhases=measured,
                phaseSeconds=phases, callerPublicationSeconds=120,
                wholeWindowSeconds=whole, windowsCallerSeconds=whole+120,
                windowsCleanupWaitSeconds=5, toolEvidenceBytes=96 << 20, controllerCPUSeconds=1800,
                controllerAddressSpaceBytes=1<<30,
                scope='derived selected test refusal policies; no fit, timing or cleanup success inferred')


def active_phase():
    return _ACTIVE.get()


def reset_phase():
    phase = _ACTIVE.get()
    if phase is not None:
        phase.close(success=False)


def validated_lifecycle_budget(value):
    """Recompute exact typed opt-in data; never trust an enlarged total alone."""
    if type(value) is not dict:
        raise ValueError('exact derived topology lifecycle budget required')
    try:
        encoded=json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)
        for variant in ('multi','mixed'):
            expected=lifecycle_budget(variant,value['measurement'])
            if encoded==json.dumps(expected,sort_keys=True,separators=(',',':'),allow_nan=False):
                return expected
    except (KeyError,TypeError,ValueError) as error:
        raise ValueError('exact derived topology lifecycle budget required') from error
    raise ValueError('exact derived topology lifecycle budget required')
