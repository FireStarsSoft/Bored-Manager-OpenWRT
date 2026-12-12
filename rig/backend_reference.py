"""Strict current-phase kernel/cache witnesses for the ucode 500/1000 window."""
import re

from cold_boot import traffic_proof
from elapsed_clock import now
from endurance import capture_sticky
from host_underlay import MAX_READ, decode, read_file
from mapping_policy import kernel_transition, strict_context, validate_context
from scale_state import ReferenceState

LABELS = ('before', 'measurement-before', 'measurement-after', 'traffic-after',
          'restored-before', 'closing')


def reference_required(report):
    """Retain the smaller/native legacy modes; fence the delivered ucode load."""
    return report.get('backend') == 'ucode' and report.get('requestedLoad') == {'wan': 500, 'lan': 1000}


def reference_complete(report):
    rows = report.get('referenceStates'); sticky = report.get('stickyWitnesses')
    if (report.get('referenceArtifactsUnchanged') is not True
            or not isinstance(rows, list) or not isinstance(sticky, list)
            or len(rows) != len(LABELS) or len(sticky) != len(LABELS)):
        return False
    try:
        context = validate_context(report.get('referenceMappingPolicy'))
        for label, row, witness in zip(LABELS, rows, sticky):
            if (not isinstance(row, dict) or row.get('label') != label or row.get('complete') is not True
                    or row.get('comparison') != 'same-phase' or row.get('mappingPolicy') != context
                    or not isinstance(witness, dict) or witness.get('label') != 'reference-'+label
                    or witness.get('complete') is not True or witness.get('comparison') != 'same-phase'
                    or row.get('state') != witness.get('closingState')):
                return False
            for proof in (row.get('kernelProof', {}), witness.get('kernelProof', {})):
                if (not isinstance(proof, dict)
                        or any(type(proof.get(key)) is not int or proof[key] != value
                        for key, value in (('wanCount', 500), ('lanCount', 1000), ('clientsPerWan', 2)))
                        or proof.get('movedClients') != [] or proof.get('remapAllowed') is not False
                        or any(proof.get(key) is not True for key in
                               ('foreignRuleOrderUnchanged', 'unrelatedRoutesUnchanged',
                                'nonPppLinksUnchanged', 'clientIdentitiesUnchanged'))):
                    return False
            proof = witness.get('stickyProof', {})
            if (not isinstance(proof, dict)
                    or any(type(proof.get(key)) is not int or proof[key] != 1000
                    for key in ('activeChoices', 'storedChoices', 'assignedAtMatches'))
                    or proof.get('allActiveClientsPersisted') is not True
                    or not isinstance(proof.get('cohortSha256'), str)
                    or not re.fullmatch('[0-9a-f]{64}', proof['cohortSha256'])):
                return False
    except (TypeError, ValueError, KeyError):
        return False
    return True


class BackendReference:
    """No repair/retry: sequential raw state/cache/state/hash under caller lease."""
    def __init__(self, vm, *, context=None):
        self.vm = vm
        self.context = validate_context(strict_context() if context is None else context)
        self.reader = ReferenceState(vm, 500, 1000, mapping_policy=self.context['mode'],
                                     mapping_policy_context=self.context)
        self.baseline = None
        vm.report.update(referenceMappingPolicy=self.context, referenceStates=[],
                         referenceArtifactsUnchanged=False)

    def capture(self, label):
        rows = self.vm.report['referenceStates']
        if label not in LABELS or any(row['label'] == label for row in rows):
            raise ValueError('unknown or duplicate backend reference boundary')
        row = dict(label=label, complete=False, comparison='same-phase', mappingPolicy=self.context,
                   beganElapsed=now())
        rows.append(row)
        try:
            self.vm.save()
            current = self.reader.read('reference-'+label)
            current = capture_sticky(self.vm, self.reader, 'reference-'+label, current,
                                     mapping_policy=self.context)
            proof = (kernel_transition(current, current, self.context, cross_outage=False)
                     if self.baseline is None else
                     traffic_proof(self.baseline, current, mapping_policy=self.context))
            witness = self.vm.report['stickyWitnesses'][-1]
            body, pin = read_file(witness['closingState']['path'], MAX_READ)
            if pin != witness['closingState'] or decode(body) != current:
                raise ValueError('backend reference closing state artifact differs')
            row.update(complete=True, state=pin, kernelProof=proof, finishedElapsed=now())
            self.vm.save()
            if self.baseline is None:
                self.baseline = current
            return current
        except (Exception, KeyboardInterrupt) as error:
            row.update(complete=False, error=type(error).__name__+': '+str(error))
            try:
                self.vm.save()
            except Exception as save_error:
                row['publicationError'] = type(save_error).__name__+': '+str(save_error)
                error.add_note('backend reference publication failed: '+str(save_error))
            raise

    def close(self):
        """Reread all retained raw/state pins before the existing disarm step."""
        self.vm.report['referenceArtifactsUnchanged'] = False
        for row in self.vm.report.get('stickyWitnesses', []):
            for name in ('openingState', 'cacheState', 'closingState'):
                expected = row.get(name)
                if expected is None and row.get('complete') is not True:
                    continue  # A failed read remains failed; retain its partial evidence.
                if not isinstance(expected, dict) or read_file(expected['path'], MAX_READ)[1] != expected:
                    raise ValueError('backend reference artifact changed/unread: '+name)
        closed = {row['label']: row for row in self.vm.report['referenceStates']}
        if any(closed.get(label, {}).get('complete') is not True for label in ('restored-before', 'closing')):
            raise ValueError('backend reference restoration proof incomplete')
        self.vm.report['referenceArtifactsUnchanged'] = True
        self.vm.save()
