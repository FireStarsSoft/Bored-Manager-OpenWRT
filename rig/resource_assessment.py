"""Read-only, separately pinned resource evidence assessment; never endurance acceptance.

The input is a closed evidence capsule, not a live job directory. All paths are
explicit manifest entries. Original diagnostic reports are never rewritten.
"""
import ast
import copy
import hashlib
import json
import math
import os
import pathlib
import re
import stat
import sys

from activity_metrics import PassCheckpoints
from endurance import Series, duration_observation, normal_evidence, sticky_complete, sticky_choices
from latency_summary import summarize
from cold_boot import traffic_proof, forwarding_proof
from daemon_recovery import identities as daemon_identities
from network_recovery import kernel_proof, platform_identities
from dhcp_renew import verify_extended
from measurement_quality import process_identity
from pass_totals import aggregate_window
from resource_review import replay_resources

MAX_JSON=64<<20
MAX_MANIFEST=16<<20
MAX_FILES=65536
MAX_TOTAL=16<<30
MAX_WINDOWS=256
MAX_ROWS=4096
MAX_RUNS=16384
CHUNK=1<<20
SHA=re.compile(r'^[0-9a-f]{64}$')
CONTROLLER_SHA='0f083df709ade2a850dd35612ef71e96ff7e7ec7a57a7ad694c8a25512411d66'
CONTEXT_CONTROLLER_SHA='0e2f115c83d9cd9f1cefa892a340221af5e0d3139d46519eadb0d25fac417a9f'
SCHEDULER_AST_SHA='f311440148574fa159f5646689fa667c782081d3144b5a6474560e2c6d082e4a'
HOST_PRODUCERS={
    'endurance_host_forwarding.py':'4962e492f002670287a6992264d2b421b54633c2d8d79f14797d65d27f41bacf',
    'host-bridge-firewall.py':'6115ba98f43674cee720bf157652d2052804f43e37e52cfb7be0aafe24a7ad0f',
    'host_underlay.py':'0e154af068cb017b610297b52a96ff5e61bd3cc87513b460afa670a2bf5761f8',
    'lab_session.py':'ffda010bff230a1440d1f64571ebb43a009bc2683e5caaeb7994edba786da415',
    'decision_session.py':'2e14f0d854ab12fd20d1708adc8f95a86e28e4a6b3fd7bcede1143092645a432',
    'rig_runner.py':'47bc9a4b0512a8222cb4f7d383a8fb745c9f9e5a5b008a4dc866636acd91096d'}
HOST_BRIDGE_PRODUCERS=(HOST_PRODUCERS['host-bridge-firewall.py'],
    '56fbe0df38bd903d82b5b98f3b55fb8d0f1146430ac959d80325764052e8bade')
# Both exact bodies emit the same host journal schema. The successor changes
# only validate_forwarding to admit closed traffic-free fixture creation;
# actual renewal/forwarding still requires the separate business raw proof.
HOST_DECISION_PRODUCERS=(HOST_PRODUCERS['decision_session.py'],
    '5694e812181bd9935620cf07c02e0f8d77a3e1113a09d3749e670940d74ee011')
# The qualified decision-session successor records kernel-omitted memory for
# verified owned zombies as None, with a reason. Command, cleanup and raw-stream
# contracts remain intact; admitting its body does not qualify a run or turn
# missing measurements into zero.


def require(value, reason):
    if not value:raise ValueError(reason)


def number(value):
    return type(value) in (int,float) and math.isfinite(value) and value>=0


def digest(data):return hashlib.sha256(data).hexdigest()


def ast_key(value):
    """Canonical explicit AST fields, independent of Python dump formatting."""
    def fields(item):
        if isinstance(item,ast.AST):return [type(item).__name__,[[name,fields(child)] for name,child in ast.iter_fields(item)]]
        if isinstance(item,list):return [fields(child) for child in item]
        if isinstance(item,bytes):return ['bytes',item.hex()]
        return item
    return json.dumps(fields(value),separators=(',',':'),ensure_ascii=True)


def exact_projection(body,changes,expected,reason):
    """Replace each complete reviewed node once, then compare the whole AST."""
    def node(text):
        value=ast.parse(text).body[0]
        return value.args if isinstance(value,ast.FunctionDef) and value.name=='_arguments' else value
    replacements={ast_key(node(before)):None if after is None else node(after)
                  for before,after in changes}
    require(len(replacements)==len(changes),reason)
    counts=dict.fromkeys(replacements,0)
    class Project(ast.NodeTransformer):
        def visit(self,value):
            identity=ast_key(value)
            if identity in replacements:
                counts[identity]+=1;return copy.deepcopy(replacements[identity])
            return super().visit(value)
    projected=Project().visit(ast.parse(body))
    require(all(n==1 for n in counts.values()) and digest(ast_key(projected).encode())==expected,reason)
    return projected


CURRENT_CONTROLLER_SHA='5595dabdac5a9f9cb80b56d30fad655ad77530f43affbaec230358725da7f54f'
# Exact opt-in resource-policy controller. No arbitrary successor body is
# admitted. Its complete diff and schedule regression accompany review.
POLICY_CONTROLLER_SHA='ec185fa0703c0933834531bc6173ee4cebb7b4f1cd821cbb096b640143620ab6'
CONTEXT_CONTROLLER_AST_SHA='b90f4324b133afaf7d7584ddc5e291dd31cbfb867972cea4f992d6dc9ffdaa97'
ORDINARY_CONTROLLER_CHANGES=[('if args.peer_profile:\n'
  '    from peer_profile import load_managed_profile, PeerProfileGuard\n'
  '    loader, peer_guard_type = (load_managed_profile, PeerProfileGuard)\n'
  "    if args.operation_mode == 'normal-operation':\n"
  '        from peer_profile import load_ordinary_profile, OrdinaryPeerProfileGuard\n'
  '        loader, peer_guard_type = (load_ordinary_profile, OrdinaryPeerProfileGuard)\n'
  '    managed_peer = loader(args.peer_profile, args.peer_profile_sha256, profile)',
  'if args.peer_profile:\n'
  '    from peer_profile import load_managed_profile, PeerProfileGuard\n'
  '    managed_peer = load_managed_profile(args.peer_profile, args.peer_profile_sha256, profile)'),
 ('peer_guard = peer_guard_type(vm, managed_peer, lock_fd)',
  'peer_guard = PeerProfileGuard(vm, managed_peer, lock_fd)')]

CURRENT_HOST_PRODUCERS={'lab_session.py': '4e3b5979e58d66e67b0f1cc671e6ae270bf0188d066286771424690602ddb27e',
 'rig_runner.py': '787a915b684f4d94ceccfd6a8a33d0904b2b2778173abb6b0122b6de341b1dee',
 'decision_session.py': 'c3016e24df14f77fa2ff9648f92db06285d4aaa866df9e2399915741bf0991cc'}
HOST_PRODUCER_PROJECTIONS={'lab_session.py': ('0c676f9ca559619e26fd3377003996b84908761363f9da3ed7657e9425411847',
                    [('self.compact_result = False', None),
                     ("save_json(self.out / 'result.json', self.report, compact=getattr(self, "
                      "'compact_result', False))",
                      "save_json(self.out / 'result.json', self.report)")]),
 'rig_runner.py': ('6d0e75902bb3abf3835cddcc4e2183b17d8e09ba167594486eb0006af235d603',
                   [('if compact:\n'
                     "    stream.write(json.dumps(value, separators=(',', ':'), ensure_ascii=False, "
                     'allow_nan=False))\n'
                     'else:\n'
                     '    json.dump(value, stream, indent=2, ensure_ascii=False, allow_nan=False)',
                     "json.dump(value, stream, indent=None if compact else 2, separators=(',', ':') if "
                     'compact else None, ensure_ascii=False, allow_nan=False)')]),
 'decision_session.py': ('d5a83f67e23f5ccdb46f4d973d1930131ed036150d38d40a46c1c20324f82c08',
                         [('def timed_command(argv, timeout_ms, *, max_timeout_ms=120000):\n'
                           '    """Pinned ucode system bounds only its direct child; signal leaves '
                           'descendants unknown."""\n'
                           '    if type(max_timeout_ms) is not int or not 0 < max_timeout_ms <= 180000 or '
                           '(not isinstance(argv, list)) or (not 0 < len(argv) <= 32) or any((not '
                           "isinstance(x, str) or not x or len(x) > 1024 or ('\\x00' in x) for x in argv)) "
                           'or (type(timeout_ms) is not int) or (not 0 < timeout_ms <= max_timeout_ms):\n'
                           "        raise ValueError('bounded direct argv/deadline required')\n"
                           "    code = f'let rc = system({json.dumps(argv)}, {timeout_ms}); "
                           'warn(sprintf("bm-decision-command rc=%J\\\\n", rc)); exit(rc === 0 ? 0 : 1);\'\n'
                           "    return '/usr/bin/ucode -e ' + shlex.quote(code)",
                           'def timed_command(argv, timeout_ms):\n'
                           '    """Pinned ucode system bounds only its direct child; signal leaves '
                           'descendants unknown."""\n'
                           '    if not isinstance(argv, list) or not 0 < len(argv) <= 32 or any((not '
                           "isinstance(x, str) or not x or len(x) > 1024 or ('\\x00' in x) for x in argv)) "
                           'or (type(timeout_ms) is not int) or (not 0 < timeout_ms <= 120000):\n'
                           "        raise ValueError('bounded direct argv/deadline required')\n"
                           "    code = f'let rc = system({json.dumps(argv)}, {timeout_ms}); "
                           'warn(sprintf("bm-decision-command rc=%J\\\\n", rc)); exit(rc === 0 ? 0 : 1);\'\n'
                           "    return '/usr/bin/ucode -e ' + shlex.quote(code)"),
                          ('def _arguments(argv, timeout=30, stdout_cap=MAX_JSON, stderr_cap=16384, '
                           'input_bytes=None, record=None, on_record=None, out_dir=None, label=None, '
                           'aggregate_cap=None, *, resource_telemetry=False, before_spawn=None):\n'
                           '    pass',
                           'def _arguments(argv, timeout=30, stdout_cap=MAX_JSON, stderr_cap=16384, '
                           'input_bytes=None, record=None, on_record=None, out_dir=None, label=None, '
                           'aggregate_cap=None, *, resource_telemetry=False):\n'
                           '    pass'),
                          ('if before_spawn is not None and (not callable(before_spawn)):\n'
                           "    raise ValueError('pre-spawn callback must be callable')",
                           None),
                          ('if before_spawn is not None:\n    before_spawn()', None)])}

# Exact policy and continuation overlays, projected OFF before applying the
# unchanged historical ordinary/context scheduler proof. Each complete node
# must occur once; the whole intermediate AST is checked at each boundary.
PRE_POLICY_CONTROLLER_AST_SHA='2510ffaf4344482b65c82872cf1d86d0ed2d640ec92533d58bca4a0e6a722dfc'
QUALIFIED_CONTROLLER_AST_SHA='0139ce81e0e67d8c4cc26cbc7cd35faac257f41d0814628e3e6654d24af30baa'
POLICY_CONTROLLER_CHANGES=[('from resource_review import load_policy, capture_identity, check_window, assess_resources, '
  'policy_unchanged',
  None),
 ("parser.add_argument('--resource-review-policy')", None),
 ("parser.add_argument('--resource-review-policy-sha256')", None),
 ('if bool(args.resource_review_policy) != bool(args.resource_review_policy_sha256):\n'
  "    parser.error('--resource-review-policy and --resource-review-policy-sha256 are required together')",
  None),
 ('resource_selection = None', None),
 ('if args.resource_review_policy:\n'
  '    resource_selection = load_policy(args.resource_review_policy, args.resource_review_policy_sha256, '
  'args.operation_mode)',
  None),
 ("if resource_selection is not None:\n    report['resourceReview'] = resource_selection", None),
 ('resource_checks = []', None),
 ('resource_history = []', None),
 ('try:\n'
  "    report['inputsUnchanged'] = report['toolHashes'] == source_hashes() and report['profileSha256'] == "
  "fingerprint(args.profile) and (report['wireSha256'] == fingerprint(original_wire)) and (host_forwarding "
  "is None or all((fingerprint(host_forwarding[k]['path']) == host_forwarding[k]['sha256'] for k in ('pin', "
  "'profilePin', 'forwardingPin', 'observationPin', 'authorityPin', 'pythonPin')))) and (managed_peer is "
  "None or fingerprint(managed_peer['pin']['path']) == managed_peer['pin']['sha256'])\n"
  '    if resource_selection is not None:\n'
  '        same_policy = policy_unchanged(resource_selection)\n'
  "        report['inputsUnchanged'] = report['inputsUnchanged'] and same_policy\n"
  '        if not same_policy:\n'
  "            report['resourceReviewInputError'] = 'resource review policy changed at close'\n"
  'except Exception as error:\n'
  "    report['provenanceError'] = str(error)\n"
  '    if resource_selection is not None:\n'
  "        report['inputsUnchanged'] = False\n"
  "        report['resourceReviewInputError'] = 'resource review policy/input unread at close'",
  'try:\n'
  "    report['inputsUnchanged'] = report['toolHashes'] == source_hashes() and report['profileSha256'] == "
  "fingerprint(args.profile) and (report['wireSha256'] == fingerprint(original_wire)) and (host_forwarding "
  "is None or all((fingerprint(host_forwarding[k]['path']) == host_forwarding[k]['sha256'] for k in ('pin', "
  "'profilePin', 'forwardingPin', 'observationPin', 'authorityPin', 'pythonPin')))) and (managed_peer is "
  "None or fingerprint(managed_peer['pin']['path']) == managed_peer['pin']['sha256'])\n"
  'except Exception as error:\n'
  "    report['provenanceError'] = str(error)"),
 ('if resource_selection is not None:\n'
  "    checks = [entry['resourceReview']['check'] for entry in report['windows'] if 'check' in "
  "entry.get('resourceReview', {})]\n"
  "    failures = [report['resourceReviewInputError']] if report.get('resourceReviewInputError') else []\n"
  "    report['policyResourceVerdict'] = assess_resources(report['metrics'], resource_selection, checks, "
  'failures=failures, history=resource_history)',
  None),
 ('resource_proof = {}', None),
 ('if resource_selection is not None:\n'
  "    row['resourceReview'] = dict(bookends=resource_proof)\n"
  '    try:\n'
  "        resource_proof['before'] = capture_identity(vm, resource_selection, label + '-resource-before')\n"
  '    except Exception as error:\n'
  "        row['resourceReview']['captureError'] = type(error).__name__ + ': ' + str(error)\n"
  "        row['resourceReview']['check'] = dict(verified=False, error='resource opening bookend "
  "unread/changed')\n"
  "        report['policyResourceVerdict'] = assess_resources(series.report(), resource_selection, "
  "resource_checks + [row['resourceReview']['check']], history=resource_history)\n"
  '        vm.save()\n'
  '        if args.continue_latency_only_failures:\n'
  "            report['resourceFailure'] = dict(window=label, verdict=report['policyResourceVerdict'])\n"
  "            vm.check(label + ' resource opening bookend valid', False)",
  None),
 ('if resource_selection is not None:\n'
  '    try:\n'
  "        resource_proof['after'] = capture_identity(vm, resource_selection, label + '-resource-after')\n"
  '    except Exception as error:\n'
  "        row['resourceReview']['captureError'] = type(error).__name__ + ': ' + str(error)\n"
  '    checked = check_window(resource_selection, raw, resource_proof)\n'
  "    row['resourceReview']['check'] = checked\n"
  '    resource_checks.append(checked)\n'
  "    report['policyResourceVerdict'] = assess_resources(series.report(), resource_selection, "
  'resource_checks, history=resource_history)\n'
  "    row['policyResourceVerdict'] = report['policyResourceVerdict']\n"
  '    vm.save()\n'
  "    if checked['verified'] is not True and args.continue_latency_only_failures:\n"
  "        report['resourceFailure'] = dict(window=label, verdict=report['policyResourceVerdict'])\n"
  "        vm.check(label + ' resource identity and footprint valid', False)",
  None),
 ('if resource_selection is not None:\n'
  "    resource_verdict = assess_resources(report['metrics'], resource_selection, resource_checks, "
  'history=resource_history)\n'
  "    row['policyResourceVerdict'] = resource_verdict\n"
  "    report['policyResourceVerdict'] = resource_verdict\n"
  '    resource_history.append(resource_verdict)\n'
  '    vm.save()',
  None),
 ('if resource_selection is None:\n'
  "    vm.check(label + ' resource growth review not required', "
  "report['metrics'].get('resourceGrowthReviewRequired') is False)\n"
  'else:\n'
  "    if resource_verdict['earlyAbort'] or resource_verdict['failFast']:\n"
  "        report['resourceFailure'] = dict(window=label, verdict=resource_verdict)\n"
  "    vm.check(label + ' policy resource review not required', not resource_verdict['earlyAbort'] and (not "
  "resource_verdict['failFast']))",
  "vm.check(label + ' resource growth review not required', "
  "report['metrics'].get('resourceGrowthReviewRequired') is False)")]
LATENCY_CONTROLLER_CHANGES=[('def final_verdict(report):\n'
  '    """Keep strict acceptance; publish only coverage from a separate evidence view."""\n'
  '    value = verdict(report)\n'
  "    if report.get('continueLatencyOnlyFailures') is True:\n"
  "        observation = verdict({**report, 'observeBudgetFailures': True})\n"
  "        value.update(observationComplete=observation['observationComplete'], "
  "overBudgetWindowCount=report['overBudgetWindowCount'])\n"
  "        if not value['complete']:\n"
  "            value['performanceAccepted'] = False\n"
  '    return value',
  None),
 ("parser.add_argument('--continue-latency-only-failures', action='store_true', help='fresh normal-operation "
  "only: continue proved duration failures; strict acceptance still fails')",
  None),
 ("if args.continue_latency_only_failures and (args.operation_mode != 'normal-operation' or "
  'args.observe_budget_failures):\n'
  "    parser.error('--continue-latency-only-failures requires normal-operation and excludes "
  "--observe-budget-failures')",
  None),
 ('observe_duration = args.observe_budget_failures or args.continue_latency_only_failures', None),
 ('if args.continue_latency_only_failures:\n'
  "    report.update(continueLatencyOnlyFailures=True, latencyContinuationPolicy='proved-duration-only-v1', "
  'observationComplete=False, budgetObservations=[], overBudgetWindowCount=0)',
  None),
 ('if observe_duration:\n'
  "    vm.check(label + ' diagnostic activity evidence', not "
  'observation_activity_problems(checkpoints.report()))',
  'if args.observe_budget_failures:\n'
  "    vm.check(label + ' diagnostic activity evidence', not "
  'observation_activity_problems(checkpoints.report()))'),
 ('report.update(final_verdict(report))', 'report.update(verdict(report))'),
 ('if observe_duration:\n'
  "    vm.check(label + ' diagnostic immutable inputs', all((result.get(k) is True for k in "
  "('sourceUnchanged', 'profileUnchanged', 'inputsUnchanged'))) and (not result.get('error')) and "
  "(type(result.get('exitCode')) is int) and (result['exitCode'] == (0 if raw.get('complete') is True else "
  "1)) and (result.get('rawComplete') is (raw.get('complete') is True)) and (result.get('complete') is "
  "(raw.get('complete') is True)) and (result.get('summaryPassed') is (raw.get('complete') is True)) and "
  "(result.get('state') == ('passed' if raw.get('complete') is True else 'failed')) and "
  "(result.get('rawSha256') == fingerprint(directory / 'raw.json')))\n"
  '    observation = duration_observation(raw)\n'
  "    observation.update(path=str(directory), startedElapsedSeconds=row['startedElapsedSeconds'], "
  "finishedElapsedSeconds=row['finishedElapsedSeconds'], rawSha256=result['rawSha256'], "
  "resultSha256=row['resultSha256'], summarySha256=fingerprint(directory / 'endurance-summary.json'))\n"
  "    report['budgetObservations'].append(observation)\n"
  "    if any((p['overBudget'] for p in observation['passes'].values())):\n"
  "        report['overBudgetWindowCount'] += 1",
  'if args.observe_budget_failures:\n'
  "    vm.check(label + ' diagnostic immutable inputs', all((result.get(k) is True for k in "
  "('sourceUnchanged', 'profileUnchanged', 'inputsUnchanged'))) and (not result.get('error')) and "
  "(type(result.get('exitCode')) is int) and (result['exitCode'] == (0 if raw.get('complete') is True else "
  "1)) and (result.get('rawComplete') is (raw.get('complete') is True)) and (result.get('complete') is "
  "(raw.get('complete') is True)) and (result.get('summaryPassed') is (raw.get('complete') is True)) and "
  "(result.get('state') == ('passed' if raw.get('complete') is True else 'failed')) and "
  "(result.get('rawSha256') == fingerprint(directory / 'raw.json')))\n"
  '    observation = duration_observation(raw)\n'
  "    observation.update(path=str(directory), startedElapsedSeconds=row['startedElapsedSeconds'], "
  "finishedElapsedSeconds=row['finishedElapsedSeconds'], rawSha256=result['rawSha256'], "
  "resultSha256=row['resultSha256'], summarySha256=fingerprint(directory / 'endurance-summary.json'))\n"
  "    report['budgetObservations'].append(observation)\n"
  "    if any((p['overBudget'] for p in observation['passes'].values())):\n"
  "        report['overBudgetWindowCount'] += 1"),
 ('if args.continue_latency_only_failures:\n'
  "    vm.check(label + ' resource growth review not required', "
  "report['metrics'].get('resourceGrowthReviewRequired') is False)",
  None),
 ('if observe_duration:\n'
  "    vm.check(label + ' diagnostic continuous evidence', not "
  "observation_metrics_problems(report['metrics'], report['budgetObservations']))\n"
  'else:\n'
  "    vm.check(label + ' continuous measurement', row['complete'] and (not report['metrics']['problems']))",
  'if args.observe_budget_failures:\n'
  "    vm.check(label + ' diagnostic continuous evidence', not "
  "observation_metrics_problems(report['metrics'], report['budgetObservations']))\n"
  'else:\n'
  "    vm.check(label + ' continuous measurement', row['complete'] and (not report['metrics']['problems']))"),
 ("vm.check(label + ' activity measurements', not (observation_activity_problems(checkpoints.report()) if "
  'observe_duration else checkpoints.problems))',
  "vm.check(label + ' activity measurements', not (observation_activity_problems(checkpoints.report()) if "
  'args.observe_budget_failures else checkpoints.problems))'),
 ('if args.continue_latency_only_failures:\n'
  "    keys += ['continueLatencyOnlyFailures', 'latencyContinuationPolicy', 'observationComplete', "
  "'overBudgetWindowCount']",
  None)]


def current_controller_projection(body):
    return exact_projection(body,ORDINARY_CONTROLLER_CHANGES,CONTEXT_CONTROLLER_AST_SHA,
                            'exact ordinary controller admission differs')


def producer_projection(name,body):
    expected,changes=HOST_PRODUCER_PROJECTIONS[name]
    return exact_projection(body,changes,expected,'exact host producer default-contract projection differs: '+name)


def scheduler_projection(body):
    """Prove the exact optional wrapper leaves the original OFF scheduler.

    Each replacement is one complete reviewed AST node, never a name-based
    allowlist. The entire projected module must equal the original module AST.
    Enabled host contexts need their own journal assessment and are refused.
    """
    def node(text):return ast.parse(text).body[0]
    def key(value):
        # Explicit fields, including None/empty lists, avoid ast.dump format
        # differences between the supported Python3.12 and3.13 runtimes.
        def fields(item):
            if isinstance(item,ast.AST):return [type(item).__name__,[[name,fields(child)] for name,child in ast.iter_fields(item)]]
            if isinstance(item,list):return [fields(child) for child in item]
            return item
        return json.dumps(fields(value),separators=(',',':'),ensure_ascii=True)
    changes=[
        ('''def activity_case(kind, plan, profile, directory, options, lock_fd, host_forwarding, event, save):
    if host_forwarding is not None and kind in ('forwarding','dhcp-renew'):
        from endurance_host_forwarding import ForwardingContext
        context=ForwardingContext(host_forwarding,profile,lock_fd,directory.with_name(directory.name+'-host-forwarding'))
        event['hostForwarding']=context.row;save()
        return context.run(plan,directory,options)
    return run_case(plan,profile,directory,options,lock_descriptor=lock_fd)''',None),
        ("parser.add_argument('--host-forwarding-request')",None),
        ("parser.add_argument('--host-forwarding-request-sha256')",None),
        ('''if bool(args.host_forwarding_request) != bool(args.host_forwarding_request_sha256):
    parser.error('--host-forwarding-request and --host-forwarding-request-sha256 are required together')''',None),
        ('host_forwarding=None',None),
        ('''if args.host_forwarding_request:
    from endurance_host_forwarding import load_request, ForwardingContext
    host_forwarding=load_request(args.host_forwarding_request,args.host_forwarding_request_sha256,profile,args.operation_mode)''',None),
        ('''if host_forwarding is not None:
    report['hostForwarding']=dict(request=host_forwarding['pin'],perActivity=True,maxWindowSeconds=2365)''',None),
        ('result=activity_case(kind,plan,profile,directory,options,lock_fd,host_forwarding,event,vm.save)',
         'result=run_case(plan,profile,directory,options,lock_descriptor=lock_fd)'),
    ]
    replacements={key(node(before)):None if after is None else node(after) for before,after in changes}
    closing=ast.parse("host_forwarding is None or all(fingerprint(host_forwarding[k]['path'])==host_forwarding[k]['sha256'] for k in ('pin','profilePin','forwardingPin','observationPin','authorityPin','pythonPin'))",mode='eval').body
    replacements[key(closing)]=None
    counts=dict.fromkeys(replacements,0)
    class Project(ast.NodeTransformer):
        def visit(self,value):
            identity=key(value)
            if identity in replacements:
                counts[identity]+=1;return copy.deepcopy(replacements[identity])
            return super().visit(value)
    tree=ast.parse(body)
    if digest(ast_key(tree).encode())!=CONTEXT_CONTROLLER_AST_SHA:
        tree=current_controller_projection(body)
    tree=Project().visit(tree)
    require(all(count==1 for count in counts.values()),'exact optional controller wrapper unsupported')
    require(digest(key(tree).encode())==SCHEDULER_AST_SHA,'original scheduling projection differs')
    return SCHEDULER_AST_SHA


def policy_scheduler_projection(body):
    """Prove the policy overlay retains the qualified original scheduler."""
    ordinary=exact_projection(body,POLICY_CONTROLLER_CHANGES,PRE_POLICY_CONTROLLER_AST_SHA,
        'exact resource policy controller projection differs')
    qualified=exact_projection(ordinary,LATENCY_CONTROLLER_CHANGES,
        QUALIFIED_CONTROLLER_AST_SHA,'exact latency continuation projection differs')
    return scheduler_projection(qualified)


def scheduling_controller(source,root):
    checksum=source.get('rig/endurance-window.py')
    require(checksum in (CONTROLLER_SHA,CONTEXT_CONTROLLER_SHA,CURRENT_CONTROLLER_SHA,POLICY_CONTROLLER_SHA),'original scheduling controller body unsupported')
    if checksum==POLICY_CONTROLLER_SHA:
        body=pinned_read(pathlib.Path(root)/'rig/endurance-window.py',checksum,MAX_JSON)
        policy_scheduler_projection(body)
    if checksum in (CONTEXT_CONTROLLER_SHA,CURRENT_CONTROLLER_SHA):
        body=pinned_read(pathlib.Path(root)/'rig/endurance-window.py',checksum,MAX_JSON)
        scheduler_projection(body)
    return checksum


def require_context_off(job,report,command):
    options=('--host-forwarding-request','--host-forwarding-request-sha256')
    activities=report.get('activities',[])
    require(not any(type(arg) is str and arg.startswith('--') and
        any(option.startswith(arg.split('=',1)[0]) for option in options) for arg in command)
        and 'hostForwarding' not in job and 'hostForwarding' not in report
        and type(activities) is list and not any(type(row) is dict and 'hostForwarding' in row for row in activities),
        'host-context-enabled capsule requires separate host journal assessment')


def host_helpers(source,identities):
    """Load captured, pinned pure oracles; never construct a host operation."""
    bodies={}
    for name,wanted in HOST_PRODUCERS.items():
        supported=(HOST_BRIDGE_PRODUCERS if name=='host-bridge-firewall.py' else
                   HOST_DECISION_PRODUCERS if name=='decision_session.py' else (wanted,))
        wanted=source.get('rig/'+name)
        require(wanted in (*supported,CURRENT_HOST_PRODUCERS.get(name)) and wanted is not None,'qualified host producer differs: '+name)
        path=pathlib.Path(__file__).parent/name
        checked_file(path,wanted,identities,name)
        bodies[name]=pinned_read(path,wanted,MAX_JSON)
        if wanted==CURRENT_HOST_PRODUCERS.get(name):producer_projection(name,bodies[name])
    tree=ast.parse(bodies['endurance_host_forwarding.py'])
    functions=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in ('need','firewall_closed')]
    require(len(functions)==2,'qualified host closure helper absent')
    closure={};exec(compile(ast.Module(body=functions,type_ignores=[]),'<pinned host closure>','exec'),closure)
    core=dict(__file__=str(pathlib.Path(__file__).with_name('host-bridge-firewall.py')),__name__='_offline_host_core')
    exec(compile(bodies['host-bridge-firewall.py'],core['__file__'],'exec'),core)
    return core,closure['firewall_closed']


def host_pin(value,kind='native'):
    fields={'path','bytes','sha256'}
    if kind=='native':fields.add('identity')
    if kind=='stream':fields.add('truncated')
    require(type(value) is dict and set(value)==fields and type(value['path']) is str
        and value['path'].startswith('/') and '..' not in value['path'].split('/')
        and type(value['bytes']) is int and 0<=value['bytes']<=MAX_JSON
        and SHA.fullmatch(value['sha256'] or '') is not None,'host artifact descriptor')
    if kind=='native':
        native=value['identity'];require(type(native) is dict and set(native)=={'device','inode','size','uid'}
            and all(type(native[k]) is int and native[k]>=0 for k in native)
            and native['size']==value['bytes'],'host native descriptor')
    if kind=='stream':require(value['truncated'] is False,'host stream truncated')
    return value


def host_artifact(capsule,pin,*,fixed=None,path=None,kind='native'):
    host_pin(pin,kind)
    if path is not None:require(pin['path']==path,'host artifact path differs')
    data=capsule.data(fixed if fixed is not None else capsule.name(pin['path']),pin['sha256'])
    require(len(data)==pin['bytes'],'host artifact size differs')
    return data


def host_phase(capsule,phase,root,comment,baseline,forwarding,providers,core,closed,observe=None):
    """Replay exact original snapshot groups around each journaled write."""
    closed(phase)
    fields={'schema','phase','complete','active','restored','applied','journal','comment','forwardingProof','remote','checks','runs',
        'before','after','protectedFirewallUnchanged','protectedNativeFirewallUnchanged','commands','executables','ownedChildClosure',
        'executableProvidersUnchanged','sourceUnchanged','finishedAt'}
    if phase.get('phase') in ('enable','restore'):fields.add('readerBudgetPlans')
    require(type(phase.get('schema')) is int and phase['schema']==1 and phase.get('phase') in ('observe','enable','restore') and phase.get('complete') is True
        and set(phase)==fields and re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+',phase.get('remote',''))
        and phase.get('comment')==comment and phase.get('executables')==providers
        and phase.get('active') is (phase['phase']=='enable') and phase.get('applied') is (phase['phase']=='enable')
        and phase.get('restored') is (phase['phase']=='restore')
        and type(phase.get('checks')) is list and phase['checks'] and all(type(row) is dict and row.get('passed') is True for row in phase['checks'])
        and all(phase.get(k) is True for k in ('protectedFirewallUnchanged','protectedNativeFirewallUnchanged'))
        and not any(phase.get(k) for k in ('error','closureError','providerError','sourceClosingError')),'host phase incomplete')
    for name in ('before','after'):core['same_context'](phase[name],baseline)
    records=phase['commands'];cursor=0;used=0;samples=[];plans=phase.get('readerBudgetPlans',[]);plan_index=0
    def command(label,tool,args,cap):
        nonlocal cursor,used
        require(cursor<len(records),'host command group missing')
        row=records[cursor];cursor+=1;ordinal=f'{cursor:03d}-{label}'
        require(row.get('label')==ordinal and row.get('command')==[providers[tool]['path'],*args]
            and row.get('exit')==0 and type(row['exit']) is int
            and type(row.get('startedAtNs')) is int and row['startedAtNs']>0
            and row['finishedAtNs']>=row['startedAtNs'] and number(row.get('elapsedSeconds'))
            and type(row.get('maxStdoutBytes')) is int and row['maxStdoutBytes']==cap
            and type(row.get('maxStderrBytes')) is int and row['maxStderrBytes']==16384
            and type(row.get('perReadTimeoutSeconds')) is int and row['perReadTimeoutSeconds']==10
            and not any(row.get(k) for k in ('readError','cleanupError','cleanupErrors','selectorCleanupError','childCleanupPending')),
            'host command order/argv/closure differs')
        stdout=host_artifact(capsule,row['stdout'],path=root+'/'+ordinal+'.stdout',kind='input')
        stderr=host_artifact(capsule,row['stderr'],path=root+'/'+ordinal+'.stderr',kind='input')
        require(len(stdout)<=cap and stderr==b'','host command output failed/capped')
        used+=len(stdout);require(used<=32<<20,'host phase raw byte cap')
        return stdout
    def snapshot():
        data={}
        for label,cap in core['SNAPSHOT_READS']:
            plain=label.removesuffix('-closing')
            if plain.startswith('link-dev-'):tool='ip';args=['-d','-j','link','show','dev',plain[len('link-dev-'):]]
            elif plain.startswith('link-master-'):tool='ip';args=['-d','-j','link','show','master',plain[len('link-master-'):]]
            elif plain.startswith('addr-dev-'):tool='ip';args=['-j','addr','show','dev',plain[len('addr-dev-'):]]
            elif plain=='nft':tool='nft';args=['--json','--handle','list','ruleset']
            elif plain=='filter':tool='iptables-save';args=['-t','filter']
            else:require(plain=='forward-counters','unknown host snapshot selector');tool='iptables';args=['-w','5','-t','filter','-nvL','FORWARD','--line-numbers']
            data[label]=command(label,tool,args,cap)
        markers={}
        for row in forwarding['selected']:markers[row['namespace']]=dict(identity={k:row[k] for k in core['client_identity'](dict(ip=row['ip'],mac=row['mac']),core['ipaddress'].ip_interface('10.10.0.1/21'))},state='ready')
        for i in (1,2,3):markers['bmr-s5l'+str(i)]=dict(identity=dict(bridge='bmr-s5l'+str(i),uplink='bmr-s5u'+str(i),downlink='bmr-s5d'+str(i)),state='ready')
        for suffix in ('','-closing'):
            links=[];addresses=[]
            for bridge in core['BRIDGES']:
                dev=decode(data['link-dev-'+bridge+suffix]);members=decode(data['link-master-'+bridge+suffix]);addr=decode(data['addr-dev-'+bridge+suffix])
                require(type(dev) is list and len(dev)==1 and dev[0].get('ifname')==bridge
                    and type(members) is list and all(r.get('master')==bridge for r in members)
                    and type(addr) is list and len(addr)==1 and addr[0].get('ifname')==bridge,'host selected snapshot unread')
                links.extend(dev);links.extend(members);addresses.extend(addr)
            require(core['owned_topology'](links,addresses,baseline['topology']['ports'],markers,forwarding['selected'])==baseline['topology'],'host raw topology differs')
        native=core['nft_state'](data['nft']);table=core['filter_state'](data['filter'],native)
        sizes={label:len(body) for label,body in data.items()};samples.append(sizes)
        return dict(filter=table,nft=native,nftSha256=core['digest'](native),filterSummary=core['filter_summary'](table),
            forwardCounters=data['forward-counters'].decode(),readLengths=sizes)
    def budget(snapshots,writes,extra=()):
        nonlocal plan_index
        require(plan_index<len(plans),'host prewrite budget absent')
        expected=core['reader_projection']([*samples,*extra],used,snapshots,writes)
        require(expected['sufficient'] and plans[plan_index]==expected,'host observed budget differs')
        plan_index+=1
    first=snapshot()
    require(all(phase['before'].get(k)==v for k,v in first.items()),'host opening raw/snapshot differs')
    current=first;kind=phase['phase'];journal=phase.get('journal')
    require(type(journal) is list and len(journal)==(0 if kind=='observe' else 4),'host exact journal cardinality')
    if kind!='observe':
        budget(9,4,[observe['before']['readLengths'],observe['after']['readLengths']] if kind=='enable' else [])
        order=core['BRIDGES'] if kind=='enable' else tuple(reversed(core['BRIDGES']))
        action='insert' if kind=='enable' else 'delete'
        for index,(row,bridge) in enumerate(zip(journal,order)):
            before=snapshot();require(before['filter']==current['filter'] and before['nft']==current['nft'],'host intervening graph drift')
            args=['-w','5','-t','filter',*(['-I','FORWARD','1'] if action=='insert' else ['-D','FORWARD']),*core['rule'](bridge,comment)]
            require(all(row.get(key) is True for key in ('attempted','commandComplete','verified'))
                and row==dict(action=action,bridge=bridge,argv=args,attempted=True,commandComplete=True,verified=True),'host exact verified inverse journal')
            budget(2*(4-index),4-index,[first['readLengths'],before['readLengths']])
            require(command(action+'-'+bridge,'iptables',args,4096)==b'','host write diagnostic')
            after=snapshot();core['nft_mutation'](before,after,comment,bridge,action)
            expected=[r for r in core['own_rows'](before['filter'],comment) if r!=['-A','FORWARD',*core['rule'](bridge,comment)]]
            if action=='insert':expected.append(['-A','FORWARD',*core['rule'](bridge,comment)])
            require(sorted(core['own_rows'](after['filter'],comment))==sorted(expected)
                and core['protected'](after['filter'],comment)==core['protected'](before['filter'],comment),'host exact filter mutation differs')
            current=after
    last=snapshot()
    require(last['filter']==current['filter'] and last['nft']==current['nft']
        and all(phase['after'].get(k)==v for k,v in last.items()) and cursor==len(records) and plan_index==len(plans),
        'host closing raw/snapshot or extra commands differs')
    require(len(core['own_rows'](last['filter'],comment))==(4 if kind=='enable' else 0)
        and core['protected'](last['filter'],comment)==baseline['filter']
        and core['nft_protected'](last['nft'],last['filter'],comment)==baseline['nft'],'host full protected baseline differs')
    guest=phase.get('runs');require(type(guest) is list and len(guest)==2,'host guest identity receipts absent')
    for row,label in zip(guest,('endurance-host-guest-identity','endurance-host-guest-closing')):
        require(row.get('label')==label and type(row.get('exit')) is int and row['exit']==0 and not row.get('timedOut'),'host guest read closure')
        require(type(row.get('file')) is str and re.fullmatch(r'[0-9]{4}-'+label,row['file']),'host guest receipt path')
        for channel in ('stdout','stderr'):
            data=capsule.data(capsule.name(root+'/'+row['file']+'.'+channel),row[channel+'Sha256'])
            require(data==(('bm-scale-s500\n'+forwarding['guestBootId']+'\n').encode() if channel=='stdout' else b''),'host guest boot receipt differs')
    return last


def host_contexts(capsule,job,report,source,identities=None):
    """Finite offline context replay, shared by smoke and full assessment."""
    command=job.get('command',[]);options=('--host-forwarding-request','--host-forwarding-request-sha256')
    enabled='hostForwarding' in job or 'hostForwarding' in report or any(type(x) is str and x.startswith('--')
        and any(option.startswith(x.split('=',1)[0]) for option in options) for x in command)
    if not enabled:
        require_context_off(job,report,command);return dict(enabled=False,contexts=0)
    require(source.get('rig/endurance-window.py') in (CONTEXT_CONTROLLER_SHA,CURRENT_CONTROLLER_SHA,POLICY_CONTROLLER_SHA),'old controller cannot have host contexts')
    for option in options:
        require(command.count(option)==1 and command.index(option)+1<len(command),'host request option pair differs')
    require(not any(type(x) is str and x.startswith('--') and any(option.startswith(x.split('=',1)[0]) for option in options)
        and x not in options for x in command),'noncanonical host request option')
    descriptor=host_pin(job.get('hostForwarding'))
    report_context=report.get('hostForwarding',{})
    require(command[command.index(options[0])+1]==descriptor['path']
        and command[command.index(options[1])+1]==descriptor['sha256']
        and type(report_context) is dict and report_context.get('perActivity') is True
        and type(report_context.get('maxWindowSeconds')) is int
        and report_context==dict(request=descriptor,perActivity=True,maxWindowSeconds=2365),'host parent request differs')
    request=decode(host_artifact(capsule,descriptor,fixed='host-context/request.json'))
    fields={'schema','executionHold','operationMode','target','profileSha256','bridges','maxWindowSeconds',
        'forwardingProof','protectedObservation','authority','sourceHashes','providers','python'}
    require(type(request) is dict and set(request)==fields and type(request['schema']) is int and request['schema']==1
        and request['executionHold'] is False and request['operationMode']=='normal-operation'
        and request['target']==dict(name='bm-scale-s500',host='127.0.0.1',port=2222)
        and type(request['maxWindowSeconds']) is int and request['maxWindowSeconds']==2365,'host request scope differs')
    expected={pathlib.PurePosixPath(name).name:pin for name,pin in source.items()
        if pathlib.PurePosixPath(name).parent==pathlib.PurePosixPath('rig')
        and pathlib.PurePosixPath(name).suffix in ('.py','.uc','.sh','.mjs','.json','.template')}
    require(request['sourceHashes']==expected and expected,'complete host source map differs')
    if identities is None:identities={}
    core,closed=host_helpers(source,identities)
    require(request['bridges']==list(core['BRIDGES']),'host bridge scope differs')
    profile=capsule.obj('profile.json')
    require(request['profileSha256']==job.get('profileSha256')==report.get('profileSha256')
        ==digest(capsule.data('profile.json')) and profile.get('role')=='scale' and profile.get('name')=='bm-scale-s500'
        and profile.get('host')=='127.0.0.1' and type(profile.get('port')) is int and profile['port']==2222,'host profile differs')
    python=host_pin(request['python'],'input')
    require(python['path']==command[0] and python['bytes']>0,'original host Python provider differs')
    providers=request['providers']
    require(type(providers) is dict and set(providers)=={'ip','iptables','iptables-save','nft'},'host four providers required')
    for name,row in providers.items():
        require(type(row) is dict and set(row)=={'path','resolved','pin'} and pathlib.PurePosixPath(row['path']).is_absolute()
            and pathlib.PurePosixPath(row['path']).name==name and row['resolved']==host_pin(row['pin'])['path']
            and row['pin']['identity']['uid']==0 and row['pin']['bytes']>0
            and pathlib.PurePosixPath(row['resolved']).name in (name,'xtables-nft-multi','xtables-legacy-multi'),'host provider descriptor differs')
    values={}
    for key,entry,limit in (('authority','authority',65536),('protectedObservation','observation',32<<20),('forwardingProof','forwarding',8<<20)):
        pin=host_pin(request[key],'input');require(0<pin['bytes']<=limit,'host input byte cap')
        values[key]=decode(host_artifact(capsule,pin,fixed='host-context/'+entry+'.json',kind='input'))
    authority=values['authority'];observation=values['protectedObservation'];forwarding=values['forwardingProof']
    require(type(authority) is dict and type(authority.get('schema')) is int
        and type(authority.get('maxWindowSeconds')) is int and authority.get('sharedHostApproved') is True
        and authority==dict(schema=1,sharedHostApproved=True,operationMode='normal-operation',bridges=list(core['BRIDGES']),
        maxWindowSeconds=2365,profileSha256=request['profileSha256'],protectedObservationSha256=request['protectedObservation']['sha256'],
        forwardingProofSha256=request['forwardingProof']['sha256']),'pinned external host authority differs')
    require(observation.get('phase')=='observe' and observation.get('complete') is True and observation.get('applied') is False
        and observation.get('active') is False and observation.get('needsTemporaryRules') is True
        and observation.get('toolHashes')==expected and observation.get('executables')==providers
        and observation.get('protectedFirewallUnchanged') is True and observation.get('protectedNativeFirewallUnchanged') is True,
        'original protected observation differs')
    closed(observation);baseline=observation['before'];core['same_context'](observation['after'],baseline)
    require(observation['after']['filter']==baseline['filter'] and observation['after']['nft']==baseline['nft'],'original protected observation drift')
    core['validate_forwarding'](forwarding,profile,baseline['host'])
    require(len(forwarding['selected'])==1000 and all(expected.get(name)==pin for name,pin in forwarding['sourceSha256'].items()),'host forwarding source/creation differs')
    ready=states(capsule,report);wire=dict(path=job['command'][job['command'].index('--wire-clients')+1],sha256=job['wireSha256'])
    previous_clients=wire_clients(capsule.obj('wire.json'))
    require(set(previous_clients)=={(r['mac'],r['ip']) for r in forwarding['selected']},'host creation/current ACK cohort differs')
    contexts=[];nonces=set();body_fields={'schema','complete','restored','active','comment','request','phases','child','startedAt',
        'maxWindowSeconds','deathCleanupGuaranteed','manualFallbackRequired','caseComplete','protectedBaselineUnchanged',
        'ownedRulesRestored','businessCleanupPending','bodyComplete','outerEndcapPending','finishedAt'}
    for event in report.get('activities',[]):
        kind=event.get('kind')
        if kind not in ('forwarding','dhcp-renew'):
            require(kind=='browser' and 'hostForwarding' not in event,'unexpected host activity context');continue
        row=event.get('hostForwarding');require(type(row) is dict and event.get('complete') is True,'host activity context absent/failed')
        root=event['path']+'-host-forwarding';publication=host_pin(row.get('publication'))
        body=decode(host_artifact(capsule,publication,path=root+'/result.json'))
        require(set(body)==body_fields and body.get('complete') is False and body.get('bodyComplete') is True
            and body.get('outerEndcapPending') is True and number(row.get('elapsedSeconds')) and row['elapsedSeconds']<=2365
            and row.get('complete') is True and row.get('bodyComplete') is True
            and row.get('outerEndcapPending') is False and row.get('operationClosedWithinWindow') is True
            and row==dict(body,complete=True,outerEndcapPending=False,elapsedSeconds=row['elapsedSeconds'],publication=publication,operationClosedWithinWindow=True),
            'host private publication/parent ACK differs')
        require(type(row['schema']) is int and row['schema']==1 and host_pin(row['request'])==descriptor
            and type(row['maxWindowSeconds']) is int and row['maxWindowSeconds']==2365
            and all(row[k] is True for k in ('restored','caseComplete','protectedBaselineUnchanged','ownedRulesRestored'))
            and all(row[k] is False for k in ('active','deathCleanupGuaranteed','manualFallbackRequired','businessCleanupPending'))
            and type(row['startedAt']) is str and row['startedAt'] and type(row['finishedAt']) is str and row['finishedAt'],'host normal closure differs')
        comment=row['comment'];core['rule'](core['BRIDGES'][0],comment)
        require(comment not in nonces,'host nonce reused across activities');nonces.add(comment)
        business=row['child'];require(type(business) is dict and set(business)=={'started','closed','command','exit'}
            and business['started'] is True and business['closed'] is True and type(business['exit']) is int and business['exit']==0,'host business child closure')
        record=business['command'];require(record.get('state')=='finished' and type(record.get('exit')) is int and record['exit']==0
            and record.get('cleanup',{}).get('stopped') is True
            and record.get('cleanup')==dict(stopped=True,errors=[],pendingPid=None)
            and not any(record.get(k) for k in ('error','artifactError')),'host business command failed/pending')
        activity=capsule.original(event['path']+'/result.json',event.get('resultSha256',event.get('sha256')))
        match=re.fullmatch(r'window-([0-9]{4})-(renew|forwarding)',event['path'].rsplit('/',1)[-1])
        require(match is not None and {'renew':'dhcp-renew','forwarding':'forwarding'}[match[2]]==kind,'host business state label differs')
        state=ready.get('window-'+match[1]+'-state');require(state is not None,'host current ready state absent')
        require(state['snapshot']['boot'].strip()==forwarding['guestBootId']
            and baseline['host']['bootId']==job['controller']['bootId'],'host guest/host epoch differs')
        raw,joined,wire,previous_clients=business_activity(capsule,event,state,wire,previous_clients,
            dict(toolHashes=expected,profileSha256=request['profileSha256']))
        require(joined==activity and raw.get('complete') is True,'host original business raw differs')
        plan=activity.get('plan',{});argv=plan.get('argv');script='transport-vm.py' if kind=='forwarding' else 'dhcp-renew-vm.py'
        require(plan.get('case')==kind and plan.get('mode')=='maintenance' and type(plan.get('timeoutSeconds')) is int
            and plan['timeoutSeconds']==1800 and type(argv) is list and len(argv)>2
            and argv[:2]==[python['path'],str(pathlib.PurePosixPath(command[1]).parent/script)]
            and record.get('argv')==argv and number(record.get('timeout')) and 0<record['timeout']<=1800
            and type(record.get('startedAtNs')) is int and record['startedAtNs']>0
            and type(record.get('finishedAtNs')) is int and record['finishedAtNs']>=record['startedAtNs']
            and activity.get('complete') is True and activity.get('exitCode')==0
            and all(activity.get(k) is True for k in ('sourceUnchanged','profileUnchanged','inputsUnchanged','rawComplete'))
            and activity.get('toolHashes')==expected and activity.get('profileSha256')==request['profileSha256'],
            'host business command/original activity plan differs')
        for option,value in (('--clients','1000'),('--wire-clients',activity.get('inputs',{}).get('wireClients',{}).get('path')),('--output',event['path']+'/raw.json')):
            require(argv.count(option)==1 and argv.index(option)+1<len(argv) and argv[argv.index(option)+1]==value and value,
                'host business full load/input/output differs')
        for channel,limit in (('stdout',32<<20),('stderr',1<<20)):
            data=host_artifact(capsule,record[channel],path=event['path']+'/business.'+channel,kind='stream')
            require(len(data)<=limit and (channel!='stderr' or not data),'host business output failed/capped')
        phases=row['phases'];require(type(phases) is dict and set(phases)=={'observe','enable','restore'},'host phase set differs')
        observed=None;previous=None
        for name in ('observe','enable','restore'):
            phase_row=phases[name];require(type(phase_row) is dict and set(phase_row)=={'path','complete','pin'}
                and phase_row['complete'] is True and phase_row['path']==root+'/'+name+'/result.json','host phase binding differs')
            phase=decode(host_artifact(capsule,phase_row['pin'],path=phase_row['path']))
            require(phase.get('phase')==name and phase.get('forwardingProof',{}).get('sha256')==request['forwardingProof']['sha256']
                and phase.get('forwardingProof',{}).get('bytes')==request['forwardingProof']['bytes']
                and phase.get('forwardingProof',{}).get('path')==request['forwardingProof']['path'],'host phase forwarding authority differs')
            if previous is not None:require(phase['before']['filter']==previous['filter'] and phase['before']['nft']==previous['nft'],'host interphase graph differs')
            previous=host_phase(capsule,phase,root+'/'+name,comment,baseline,forwarding,providers,core,closed,observed)
            if name=='observe':observed=phase
        contexts.append(dict(path=root,kind=kind,comment=comment,elapsedSeconds=row['elapsedSeconds'],publication=publication,
            sourceProviderClosed=True,exactFourRestored=True,parentACK=True))
    require(contexts and any(row['kind']=='forwarding' for row in contexts) and any(row['kind']=='dhcp-renew' for row in contexts),'host smoke requires renewal and forwarding contexts')
    for name in HOST_PRODUCERS:checked_file(pathlib.Path(__file__).parent/name,source['rig/'+name],identities,name)
    return dict(enabled=True,contexts=len(contexts),maxWindowSeconds=2365,rows=contexts,complete=True,
        scope='finite pinned normal host context journals only; no24h/performance conclusion')


def decode(data):
    def pairs(rows):
        out={}
        for key,value in rows:
            require(key not in out,'duplicate JSON key: '+key);out[key]=value
        return out
    def finite_float(token):
        value=float(token);require(math.isfinite(value),'nonfinite JSON exponent');return value
    return json.loads(data,object_pairs_hook=pairs,parse_float=finite_float,
        parse_constant=lambda value:(_ for _ in ()).throw(ValueError('nonfinite JSON')))


def relative(value):
    require(isinstance(value,str) and value and '\\' not in value,'relative POSIX artifact path required')
    parts=value.split('/')
    require(not value.startswith('/') and all(part not in ('','.','..') for part in parts),'unsafe artifact path')
    return value


def pinned_read(path,pin,limit):
    require(SHA.fullmatch(pin or '') is not None,'SHA256 required')
    path=path.absolute();data,identity,checksum=physical_read(path,limit)
    require(checksum==pin,'pinned input changed')
    require(physical_read(path,limit,retain=False)[1]==identity,'pinned input identity changed');return data


def physical_read(path,limit,*,retain=True):
    """POSIX openat walk: no stat/read path race, symlink or linked ancestor."""
    path=path.absolute();require(os.name=='posix' and hasattr(os,'O_NOFOLLOW'),'POSIX nofollow file API required')
    directory=os.open(path.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    parents=[];leaf=None
    def identity(info):return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_mode,info.st_nlink)
    def parent_identity(info):return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)
    try:
        parents.append(parent_identity(os.fstat(directory)))
        for part in path.parts[1:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
            os.close(directory);directory=child;parents.append(parent_identity(os.fstat(directory)))
        leaf=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        before=os.fstat(leaf);require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=limit,'regular single-link bounded input required')
        checksum=hashlib.sha256();chunks=[];count=0
        while True:
            chunk=os.read(leaf,min(CHUNK,limit-count+1))
            if not chunk:break
            count+=len(chunk);require(count<=limit,'input grew over read cap');checksum.update(chunk)
            if retain:chunks.append(chunk)
        require(identity(os.fstat(leaf))==identity(before) and count==before.st_size,'input changed during fd read')
        closing=physical_identity(path)
        require(closing==(identity(before),tuple(parents)),'input path/ancestor changed during fd read')
        return b''.join(chunks) if retain else None,(identity(before),tuple(parents)),checksum.hexdigest()
    finally:
        if leaf is not None:os.close(leaf)
        os.close(directory)


def physical_identity(path,directory_only=False):
    """Reopen every path component without following links; no content read."""
    path=path.absolute();require(os.name=='posix' and hasattr(os,'O_NOFOLLOW'),'POSIX nofollow file API required')
    fd=os.open(path.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);parents=[]
    def parent(info):return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)
    try:
        parents.append(parent(os.fstat(fd)))
        parts=path.parts[1:] if directory_only else path.parts[1:-1]
        for part in parts:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=child;parents.append(parent(os.fstat(fd)))
        if directory_only:return tuple(parents)
        leaf=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        try:
            info=os.fstat(leaf);require(stat.S_ISREG(info.st_mode) and info.st_nlink==1,'single-link regular input required')
            return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_mode,info.st_nlink),tuple(parents)
        finally:os.close(leaf)
    finally:os.close(fd)


class Capsule:
    def __init__(self,root,manifest_path,pin,original_root):
        self.root=pathlib.Path(root).absolute()
        require(self.root.is_dir() and not self.root.is_symlink(),'physical capsule directory required')
        self.manifest_path=pathlib.Path(manifest_path);self.manifest_pin=pin
        self.manifest=decode(pinned_read(self.manifest_path,pin,MAX_MANIFEST))
        self.manifest_identity=physical_identity(self.manifest_path.absolute())
        require(type(self.manifest) is dict and 1<=len(self.manifest)<=MAX_FILES,'artifact manifest scope')
        require(isinstance(original_root,str) and original_root.startswith('/') and not original_root.endswith('/'),'original run root required')
        require('..' not in original_root.split('/'),'unsafe original root')
        self.original_root=original_root;self.identities={};self.total=0
        for name,row in self.manifest.items():
            relative(name)
            require(type(row) is dict and set(row)=={'bytes','sha256'} and type(row['bytes']) is int and row['bytes']>=0
                and SHA.fullmatch(row['sha256'] or '') is not None,'artifact pin schema')
            self.total+=row['bytes']
        require(self.total<=MAX_TOTAL,'aggregate artifact bytes cap')

    def verify(self):
        for name,row in self.manifest.items():
            path=self.root/name;_,identity,checksum=physical_read(path,row['bytes'],retain=False)
            require(identity[0][2]==row['bytes'],'artifact size changed: '+name)
            before=self.identities.get(name)
            require(before is None or before==identity,'artifact identity changed: '+name)
            require(checksum==row['sha256'],'artifact SHA changed: '+name)
            self.identities[name]=identity
        pinned_read(self.manifest_path,self.manifest_pin,MAX_MANIFEST)
        require(physical_identity(self.manifest_path.absolute())==self.manifest_identity,'manifest identity changed')

    def name(self,original):
        require(isinstance(original,str) and original.startswith(self.original_root+'/'),'foreign original evidence path')
        return 'run/'+relative(original[len(self.original_root)+1:])

    def data(self,name,pin=None):
        require(name in self.manifest,'undeclared artifact: '+name)
        row=self.manifest[name];require(row['bytes']<=MAX_JSON,'JSON/raw artifact cap')
        if pin is not None:require(row['sha256']==pin,'referenced artifact pin differs')
        path=self.root/name;data,identity,checksum=physical_read(path,MAX_JSON)
        require(name not in self.identities or identity==self.identities[name],'artifact identity changed before read')
        self.identities.setdefault(name,identity)
        require(checksum==row['sha256'] and len(data)==row['bytes'],'artifact changed before read')
        return data

    def obj(self,name,pin=None):return decode(self.data(name,pin))
    def original(self,path,pin=None):return self.obj(self.name(path),pin)


def source_check(root,manifest_path,pin,identities=None):
    root=pathlib.Path(root).absolute();manifest_path=pathlib.Path(manifest_path)
    require(root.is_dir() and not root.is_symlink(),'physical frozen source required')
    manifest=decode(pinned_read(manifest_path,pin,MAX_MANIFEST))
    manifest_identity=physical_identity(manifest_path.absolute())
    if identities is not None:
        require('@manifest' not in identities or identities['@manifest']==manifest_identity,'source manifest identity changed')
        identities['@manifest']=manifest_identity
    require(type(manifest) is dict and 1<=len(manifest)<=4096,'source manifest scope')
    for name,wanted in manifest.items():
        require(SHA.fullmatch(wanted or '') is not None,'source pin malformed')
        _,identity,checksum=physical_read(root/relative(name),MAX_JSON,retain=False)
        require(checksum==wanted,'frozen source changed: '+name)
        if identities is not None:
            require(name not in identities or identities[name]==identity,'source identity changed: '+name);identities[name]=identity
    return manifest


def strict_report(report):
    require(type(report) is dict,'original report object required')
    for key in ('complete','enduranceAccepted','performanceAccepted','afterFaultAcceptance','calibrated'):
        require(report.get(key) is False,'original diagnostic flag changed: '+key)
    for key in ('observeBudgetFailures','diagnosticOnly','observationComplete','inputsUnchanged','stateProved','continuousIdentities'):
        require(report.get(key) is True,'original observation incomplete: '+key)
    require(report.get('operationMode')=='normal-operation' and normal_evidence(report),'ordinary evidence required')
    require(report.get('target')=='bm-scale-s500' and report.get('ssh')=='127.0.0.1:2222','target differs')
    require(report.get('requestedLoad')=={'wan':500,'lan':1000},'target load differs')
    require(type(report.get('requestedSeconds')) is int and report['requestedSeconds']==86400,'one original24h run required')
    require(report.get('elapsedClock')=='CLOCK_MONOTONIC_RAW','host monotonic raw clock required')
    require(isinstance(report.get('finishedAt'),str) and report['finishedAt'],'unfinished original report')
    require(not any(report.get(key) for key in ('error','provenanceError','recoveryError','peerProfileError','publicationError')),'original run has failure')
    for key in ('elapsedSeconds','observedSeconds'):
        require(number(report.get(key)) and report[key]>=86400,'insufficient monotonic duration')
    windows=report.get('windows')
    require(type(windows) is list and 6<=len(windows)<=MAX_WINDOWS,'window scope/trend count')
    previous=0
    for index,row in enumerate(windows):
        require(type(row) is dict and row.get('complete') is True,'original window incomplete')
        start,end=row.get('startedElapsedSeconds'),row.get('finishedElapsedSeconds')
        require(number(start) and number(end) and previous<=start<end<=report['elapsedSeconds'],'window monotonic boundaries')
        require(row.get('path','').endswith('/window-'+format(index,'04d')),'window ordering differs')
        previous=end
    observed=windows[-1]['startedElapsedSeconds']-windows[0]['finishedElapsedSeconds']
    require(observed>=86400 and abs(observed-report['observedSeconds'])<1e-6,'duration does not recompute')
    require(type(report.get('overBudgetWindowCount')) is int and report['overBudgetWindowCount']==0,'original overbudget windows')
    checks=report.get('checks')
    require(type(checks) is list and checks and len(checks)<=65536 and all(type(row) is dict and row.get('passed') is True for row in checks),'original checks failed/unread')
    return windows


def child(capsule,event,latency=False,wire=None,provenance=None):
    name=capsule.name(event['path'])
    result=capsule.obj(name+'/result.json',event.get('resultSha256',event.get('sha256')))
    require(result.get('complete') is True and result.get('state')=='passed' and type(result.get('exitCode')) is int
        and result['exitCode']==0 and result.get('finishedAt') and not result.get('error'),'child failed/partial')
    for key in ('sourceUnchanged','profileUnchanged','inputsUnchanged','rawComplete'):
        require(result.get(key) is True,'child provenance/completion: '+key)
    require(result.get('elapsedClock')=='CLOCK_MONOTONIC_RAW' and number(result.get('elapsedSeconds')),'child monotonic duration unread')
    if wire is not None:require(result.get('inputs',{}).get('wireClients')==wire,'child current wire input differs')
    if provenance is not None:
        require(result.get('toolHashes')==provenance['toolHashes'] and result.get('profileSha256')==provenance['profileSha256'],'child source/profile differs from original controller')
    raw=capsule.obj(name+'/raw.json',result.get('rawSha256'))
    require(raw.get('complete') is True and not raw.get('error'),'original raw failed')
    if latency:
        require(result.get('summaryPassed') is True,'child summary failed')
        summary=summarize(raw)
        require(summary['passed'] is True and summary['problems']==[] and summary.get('diagnosticOnly') is False,'strict raw gates fail')
        require(duration_observation(raw)['problems']==[],'nonordinary/optional omission schema differs')
        require(raw.get('schema')==4 and type(raw['schema']) is int and raw.get('requestedSamples')==20
            and raw.get('expectedBackend')=='ucode' and raw.get('requestedLoad')=={'sessions':500,'assignments':1000},'raw measurement scope')
        require(capsule.obj(name+'/summary.json',result['summarySha256'])==summary,'saved summary differs from replay')
    return raw,result


def artifact_negative_policy(report,required=False):
    names=['missing-signature','untrusted-signer','changed-manifest']+['signed-wrong-'+name for name in ('schema','identity','portable','owner','path','hash','firmware')]+['changed-'+name for name in ('luci-original.uc','luci-patched.uc','apply-luci-backport.sh')]+['linked-payload']
    artifact=report.get('artifact')
    if artifact is None:
        require(not required,'signed artifact rejection evidence absent');return {}
    require(type(artifact) is dict and artifact.get('signatureChecksPassed') is True
        and artifact.get('temporarySigningKeysRemoved') is True,'artifact verification/cleanup incomplete')
    rows=artifact.get('negativeCases');require(type(rows) is list and [row.get('name') for row in rows]==names,'artifact expected-nonzero policy differs')
    result={}
    for row in rows:
        require(type(row.get('exit')) is int and 1<=row['exit']<=255 and row.get('passed') is True
            and row.get('liveFileUnchanged') is True,'artifact expected rejection failed')
        result['artifact-reject-'+row['name']]=row['exit']
    return result


def run_evidence(capsule,report):
    rows=report.get('runs');require(type(rows) is list and 1<=len(rows)<=MAX_RUNS,'command receipt scope')
    indexed={};previous=-1;policy=artifact_negative_policy(report)
    for index,row in enumerate(rows):
        require(type(row) is dict and isinstance(row.get('label'),str) and isinstance(row.get('file'),str),'command receipt schema')
        require(row['label'] not in indexed,'duplicate command receipt label')
        require(re.fullmatch(r'[0-9]{4,5}-[A-Za-z0-9_.-]+',row['file']) is not None,'command receipt filename')
        sequence=int(row['file'].split('-',1)[0]);require(sequence>previous,'command receipt order differs');previous=sequence
        require(type(row.get('exit')) is int and not row.get('timedOut'),'command still active/timed out')
        require(row['exit']==policy.get(row['label'],0),'unexpected command exit: '+row['label'])
        for channel in ('stdout','stderr'):
            capsule.data('run/'+row['file']+'.'+channel,row.get(channel+'Sha256'))
        indexed[row['label']]=row
    require(set(policy)<=set(indexed),'missing expected rejection receipt')
    def output(label):
        require(label in indexed,'missing command receipt: '+label)
        row=indexed[label];require(row['exit']==0,'required command failed: '+label)
        require(capsule.data('run/'+row['file']+'.stderr')==b'','required command stderr: '+label)
        return capsule.data('run/'+row['file']+'.stdout')
    output.order={label:index for index,label in enumerate(indexed)}
    for label in policy:
        name=label[len('artifact-reject-'):]
        require(output('artifact-live-'+name).decode().split()[0]==report['luciWindow']['originalSha256'],'artifact rejection changed live file')
    return output


def checkpoints(report,output):
    actual=report.get('activityMetrics');require(type(actual) is dict,'activity counters missing')
    rows=actual.get('checkpoints');require(type(rows) is list and 1<=len(rows)<=MAX_ROWS,'checkpoint scope')
    rebuilt=PassCheckpoints();labels=[];previous=-1
    for row in rows:
        require(type(row) is dict and row.get('recovery') is False and number(row.get('readSeconds')),'checkpoint type/recovery')
        label=row['label'];require(label not in labels,'duplicate checkpoint');labels.append(label)
        if hasattr(output,'order'):
            positions=[output.order.get(label+'-'+name+'-stats',-1) for name in ('pppoe','binding')]
            require(previous<positions[0]<positions[1],'checkpoint command order differs');previous=positions[1]
        value={name:decode(output(label+'-'+name+'-stats')) for name in ('pppoe','binding')}
        proof=rebuilt.add(label,value,recovery=False)
        require(proof['passes']==row.get('passes') and proof['problems']==row.get('problems'),'checkpoint does not replay')
    require(rebuilt.problems==[] and actual.get('problems')==[],'activity pass failures')
    return labels


def counter_join(report,output,boundaries):
    """Join child raw and parent activity counters on their actual source order."""
    previous=None;joined=0
    def add(current):
        nonlocal previous,joined
        if previous is not None:
            for name in ('pppoe','binding'):
                delta=aggregate_window(dict(samples=[previous,current]),name)
                require(all(delta[key]==0 for key in ('unread','errors','clockErrors','overBudget')),'raw/checkpoint joined counter failure: '+name)
            joined+=1
        previous=current
    def checkpoint(label):
        add({name:dict(value=decode(output(label+'-'+name+'-stats'))) for name in ('pppoe','binding')})
    checkpoint('initial-passes')
    events={}
    for event in report['activities']:events.setdefault(event['path'].rsplit('/',1)[-1].rsplit('-',1)[0],[]).append(event)
    for index,(first,last) in enumerate(boundaries):
        label='window-'+format(index,'04d');add(first);add(last);checkpoint(label+'-state-passes')
        for event in events.get(label,[]):
            activity=event['path'].rsplit('/',1)[-1];checkpoint(activity+'-before');checkpoint(activity+'-after')
        if index+1<len(boundaries):checkpoint(label+'-all-activities-after')
    return dict(intervals=joined,allJoinedIntervalsPassed=True,scope='actual parent/child cumulative pass observations in frozen controller order')


def activity_schedule(report,by_window):
    """Interval-censored replay of the frozen due-at-next-window controller.

    No wall-clock conversion: decisions and completion are only bounded by the
    preceding measured window and following measured window. A feasible timing
    interval plus the exact frozen control order certifies this schedule; it
    does not claim an exact activity timestamp or a separate latency threshold.
    """
    windows=report['windows'];proof={}
    for kind,period in (('dhcp-renew',14400),('browser',21600)):
        due_low=due_high=0;low_open=False;prior_finish=None;skipped=[];events=[]
        for index in range(len(windows)-1):
            lower=windows[index]['finishedElapsedSeconds'];upper=windows[index+1]['startedElapsedSeconds']
            require(number(lower) and number(upper) and lower<upper,'activity scheduling interval unread/empty')
            present=any(k==kind for k,e in by_window.get(index,[]))
            if not present:
                require(index!=0,'initial due activity absent: '+kind)
                require(lower<due_high,'definitely missed due activity: '+kind)
                if lower>=due_low:due_low=lower;low_open=True
                skipped.append(index)
                continue
            require(due_low<=upper,'activity definitely before due: '+kind)
            decision_upper=min(due_high,upper)
            require(due_low<decision_upper or (due_low==decision_upper and not low_open),'activity cadence intervals inconsistent: '+kind)
            # Completion follows the decision; its actual instant stays unknown.
            completion_low=max(lower,due_low)
            require(completion_low<=upper,'activity completion interval inconsistent')
            previous_window=windows[index-1]['finishedElapsedSeconds'] if index else 0
            events.append(dict(window=index,decisionInterval=[lower,upper],completionInterval=[completion_low,upper],
                feasibleDueInterval=[due_low,decision_upper],dueLowerOpen=low_open,latenessUpperSeconds=upper-due_low,
                schedulingSpanSeconds=upper-previous_window,precedingSkippedWindows=skipped))
            low_open=low_open and due_low>=lower
            prior_finish=(completion_low,upper);due_low=completion_low+period;due_high=upper+period;skipped=[]
        require(prior_finish is not None,'activity schedule absent')
        proof[kind]=dict(periodSeconds=period,events=events,trailingSkippedWindows=skipped,exactActivityTimesKnown=False)
    return proof


def states(capsule,report):
    require(sticky_complete(report),'missing original sticky state boundary')
    previous=None;ready={}
    for witness in report['stickyWitnesses']:
        require(witness.get('comparison')=='same-phase' and number(witness.get('beganElapsed'))
            and number(witness.get('finishedElapsed')) and witness['finishedElapsed']>=witness['beganElapsed'],'sticky boundary clock/schema')
        label=witness['label']
        require(capsule.name(witness['openingState']['path'])=='run/'+label+'-state.json'
            and capsule.name(witness['closingState']['path'])=='run/'+label+'-sticky-closing-state.json','sticky state path/control order differs')
        require(all(witness['cacheState'].get(key)==witness['cacheRead']['stdout'].get(key) for key in ('path','sha256','bytes')),'sticky cache receipt join differs')
        for key in ('cacheRead','closingHashRead'):
            command=witness[key];cleanup=command.get('cleanup',{})
            require(command.get('state')=='finished' and type(command.get('exit')) is int and command['exit']==0
                and cleanup.get('stopped') is True and cleanup.get('errors')==[] and cleanup.get('pendingPid') is None,'sticky command/cleanup failed')
            for channel in ('stdout','stderr'):
                row=command[channel];require(row.get('truncated') is False,'sticky truncated')
                data=capsule.data(capsule.name(row['path']),row['sha256'])
                require(len(data)==row['bytes'] and (channel!='stderr' or not data),'sticky command bytes/stderr')
        def load(key):
            pin=witness[key];data=capsule.data(capsule.name(pin['path']),pin['sha256'])
            require(len(data)==pin['bytes'],'state pin size differs');return decode(data)
        before,after=load('openingState'),load('closingState')
        cache=capsule.data(capsule.name(witness['cacheState']['path']),witness['cacheState']['sha256'])
        proof=sticky_choices(cache,before['inventory']);require(proof==witness['stickyProof'],'sticky proof does not replay')
        require(sticky_choices(cache,after['inventory'])==proof,'closing sticky differs')
        require(traffic_proof(before,after)==witness['kernelProof'],'same-phase kernel proof differs')
        expected=(digest(cache)+'  /etc/bm/state/wanbind-rig_clients.json\n').encode()
        require(capsule.data(capsule.name(witness['closingHashRead']['stdout']['path']))==expected,'sticky closing hash differs')
        for state in (before,after):
            require(len(state['inventory']['sessions'])==500 and len(state['inventory']['assignments'])==1000,'full inventory scope differs')
            kernel_proof(state['snapshot'],state['snapshot'],state['inventory'],state['inventory'],require_recreated=False)
            if previous is not None:
                for key,value in previous['snapshot'].items():
                    if key not in ('rules','routes','links','vlans'):require(state['snapshot'].get(key)==value,'state changed: '+key)
                require(daemon_identities(previous['daemons'])==daemon_identities(state['daemons']),'daemon identity changed')
                require(platform_identities(previous['platform'])==platform_identities(state['platform']),'platform identity changed')
                kernel_proof(previous['snapshot'],state['snapshot'],previous['inventory'],state['inventory'],require_recreated=False)
            previous=state
        ready[witness['label']]=after
    return ready


def state_clock(report):
    """Infer only a feasible host-clock origin interval from original brackets."""
    require(sticky_complete(report),'sticky clock boundaries absent')
    lower=0;upper=float('inf');previous=0;windows=report['windows']
    for row in report['stickyWitnesses']:
        began,finished=row.get('beganElapsed'),row.get('finishedElapsed')
        require(number(began) and number(finished) and previous<=began<=finished,'sticky monotonic order differs')
        previous=finished;label=row['label']
        if label=='before':
            lower=max(lower,finished-windows[0]['startedElapsedSeconds']);upper=min(upper,began)
        else:
            index=int(label.split('-')[1]);end=windows[index]['finishedElapsedSeconds']
            next_start=windows[index+1]['startedElapsedSeconds'] if index+1<len(windows) else report['elapsedSeconds']
            lower=max(lower,finished-next_start);upper=min(upper,began-end)
    require(lower<=upper and math.isfinite(upper),'sticky/parent monotonic clock brackets inconsistent')
    for row in report['activityMetrics']['checkpoints']:
        label=row['label'];duration=row['readSeconds']
        if label=='initial-passes':span=windows[0]['startedElapsedSeconds']
        else:
            match=re.match(r'window-([0-9]{4})-',label);require(match is not None,'checkpoint clock label differs')
            index=int(match[1]);require(index<len(windows),'checkpoint beyond windows')
            end=windows[index+1]['startedElapsedSeconds'] if index+1<len(windows) else report['elapsedSeconds']
            span=end-windows[index]['finishedElapsedSeconds']
        require(number(duration) and duration<=span,'checkpoint duration exceeds parent bracket')
    return dict(clock='CLOCK_MONOTONIC_RAW',feasibleOriginInterval=[lower,upper],exactOriginKnown=False,
        exactCheckpointTimesKnown=False,method='pinned controller order and original monotonic sticky/interwindow brackets')


def business_activity(capsule,event,ready,wire,previous_clients,provenance):
    """The original finite functional oracle, shared by smoke and full runs."""
    raw,result=child(capsule,event,wire=wire,provenance=provenance)
    if event['kind']=='forwarding':forwarding_proof(raw,ready,wire)
    else:
        require(event['kind']=='dhcp-renew' and raw.get('input')==wire,'DHCP previous real wire input differs')
        require(raw.get('kind')=='DHCP unicast RENEWING through existing client namespaces' and all(type(raw.get(k)) is int and raw[k]==1000 for k in ('requested','acknowledged','renewed'))
            and raw.get('reusedAcknowledged')==0 and type(raw['reusedAcknowledged']) is int,'DHCP actual ACK scope')
        for key in ('configUnchanged','bootUnchanged','inputUnchanged','sourceUnchanged','namespaceRestored'):
            require(raw.get(key) is True,'DHCP provenance/cleanup: '+key)
        clients=raw.get('clients');require(type(clients) is list and len(clients)==1000,'DHCP clients unread')
        identities=set()
        for client in clients:
            require(type(client) is dict and client.get('state')=='bound' and type(client.get('xid')) is int
                and type(client.get('previousXid')) is int and client['xid']!=client['previousXid']
                and number(client.get('sentAtSeconds')) and number(client.get('acknowledgedAtSeconds'))
                and client['acknowledgedAtSeconds']>=client['sentAtSeconds'],'DHCP actual new wire ACK unread')
            key=(client.get('mac'),client.get('ip'));require(all(isinstance(v,str) and v for v in key) and key not in identities,'DHCP cohort duplicate/unread');identities.add(key)
            require(previous_clients.get(key)==client['previousXid'],'DHCP previous XID differs from pinned prior ACK')
        require(identities=={(row['mac'],row['ip']) for row in ready['inventory']['assignments']},'DHCP cohort differs from ready state')
        verify_extended(raw['leaseBefore'],raw['leaseAfter'],clients)
        previous_clients=wire_clients(raw)
        wire=dict(path=event['path']+'/raw.json',sha256=result['rawSha256'])
    return raw,result,wire,previous_clients


def activities(capsule,report,ready,labels,wire,source=None):
    rows=report['activities'];require(1<=len(rows)<=MAX_ROWS,'activity scope')
    counts={kind:0 for kind in ('forwarding','dhcp-renew','browser')};expected=['initial-passes'];by_window={};previous_index=-1
    previous_clients=wire_clients(capsule.obj('wire.json'))
    for event in rows:
        kind=event.get('kind');require(kind in counts and event.get('complete') is True,'ordinary activity failed')
        match=re.fullmatch(r'window-([0-9]{4})-(renew|browser|forwarding)',event['path'].rsplit('/',1)[-1])
        require(match is not None and {'renew':'dhcp-renew','browser':'browser','forwarding':'forwarding'}[match[2]]==kind,'activity label/kind')
        index=int(match[1]);require(index<len(report['windows'])-1,'activity outside original window')
        require(index>=previous_index,'global activity order differs');previous_index=index
        by_window.setdefault(index,[]).append((kind,event));counts[kind]+=1
    for index in range(len(report['windows'])):
        label='window-'+format(index,'04d');expected.append(label+'-state-passes')
        events=by_window.get(index,[])
        if index==len(report['windows'])-1:require(not events,'activity after terminal window');continue
        require(events and events[-1][0]=='forwarding' and len({kind for kind,event in events})==len(events),'activity schedule incomplete/duplicate')
        require([kind for kind,event in events]==[kind for kind in ('dhcp-renew','browser','forwarding') if any(k==kind for k,e in events)],'activity order differs')
        for kind,event in events:
            span=report['windows'][index+1]['startedElapsedSeconds']-report['windows'][index]['finishedElapsedSeconds']
            suffix={'dhcp-renew':'renew','browser':'browser','forwarding':'forwarding'}[kind]
            expected.extend((label+'-'+suffix+'-before',label+'-'+suffix+'-after'))
            if kind=='browser':
                result=capsule.original(event['path']+'/result.json',event.get('sha256'))
                require(event.get('childComplete') is True and type(event.get('exitCode')) is int and event['exitCode']==0
                    and result.get('complete') is True and result.get('expectedClients')==1000
                    and result.get('target')=='bm-scale-s500' and result.get('sessionDestroyed') is True,'browser failed/partial')
                require(number(event.get('diagnosticSeconds')) and event['diagnosticSeconds']<=span,'browser duration exceeds scheduling bracket')
                checks=result.get('checks');require(type(checks) is list and checks and all(row.get('pass') is True for row in checks),'browser checks failed')
                require(result.get('profileSha256')==report['profileSha256'],'browser profile differs')
                pins=result.get('sourceHashes');require(type(pins) is dict and pins,'browser source hashes absent')
                if source is not None:require(all(source.get(name)==pin for name,pin in pins.items()),'browser source differs from original frozen source')
                for key in ('stdout','stderr','resultEvidence'):
                    pin=event[key];require(pin.get('available') is True and pin.get('complete') is True and pin.get('capped') is False and pin.get('truncated') is False,'browser retained evidence incomplete')
                    require(len(capsule.data(capsule.name(pin['path']),pin['sha256']))==pin['bytes'],'browser evidence bytes differ')
            else:
                raw,result,wire,previous_clients=business_activity(capsule,event,ready[label+'-state'],wire,previous_clients,report)
                require(result['elapsedSeconds']<=span,'activity duration exceeds scheduling bracket')
        expected.append(label+'-all-activities-after')
    require(labels==expected,'missing/reordered activity checkpoint schedule')
    require(all(counts[k]>=n for k,n in (('forwarding',3),('dhcp-renew',2),('browser',2))),'insufficient activities')
    require(report.get('activityCounts')=={**counts,'reconnect':0},'activity count receipt differs')
    return counts,activity_schedule(report,by_window)


def wire_clients(raw):
    require(type(raw) is dict and raw.get('complete') is True and type(raw.get('clients')) is list
        and len(raw['clients'])==1000 and all(type(raw.get(k)) is int and raw[k]==1000 for k in ('requested','acknowledged')),'prior wire ACK scope unread')
    result={}
    for row in raw['clients']:
        require(type(row) is dict and row.get('state')=='bound' and type(row.get('xid')) is int and 0<=row['xid']<1<<32,'prior wire ACK unread')
        key=(row.get('mac'),row.get('ip'));require(all(isinstance(value,str) and value for value in key) and key not in result,'prior wire ACK cohort ambiguous')
        result[key]=row['xid']
    return result


def browser_preflight(capsule,report,source):
    event=report.get('browserPreflight');require(type(event) is dict and event.get('complete') is True
        and event.get('childComplete') is True and type(event.get('exitCode')) is int and event['exitCode']==0,'browser preflight failed/partial')
    result=capsule.original(event['path']+'/result.json',event.get('sha256'))
    require(result.get('complete') is True and result.get('contactedRouter') is False and result.get('privateFileReadable') is True
        and result.get('profileSha256')==report['profileSha256'] and result.get('finishedAt'),'browser preflight proof differs')
    for key,name in (('sourceSha256','rig/browser-preflight.mjs'),('caseSha256','rig/luci_case.mjs'),('lockSha256','package-lock.json')):
        require(result.get(key)==source.get(name) and SHA.fullmatch(result.get(key,'')),'browser preflight source differs')
    for key in ('stdout','stderr','resultEvidence'):
        pin=event[key];require(pin.get('available') is True and pin.get('complete') is True and pin.get('capped') is False and pin.get('truncated') is False,'browser preflight retained bytes incomplete')
        require(len(capsule.data(capsule.name(pin['path']),pin['sha256']))==pin['bytes'],'browser preflight bytes differ')


def assess(request,request_sha256):
    """Return a separate conclusion; raises on any unread/failed original gate."""
    request=pathlib.Path(request).absolute();config=decode(pinned_read(request,request_sha256,MAX_MANIFEST))
    request_identity=physical_identity(request)
    required={'schema','capsuleRoot','manifest','manifestSha256','originalRunRoot','sourceRoot','sourceManifest','sourceManifestSha256','runtimePins','assessorSourcePins'}
    require(type(config) is dict and set(config)==required and type(config['schema']) is int and config['schema']==1,'assessment request schema')
    source_identities={};runtime_identities={};helper_identities={};assessor_identities={}
    runtime_check(config['runtimePins'],runtime_identities)
    assessor_check(config['assessorSourcePins'],assessor_identities)
    source=source_check(config['sourceRoot'],config['sourceManifest'],config['sourceManifestSha256'],source_identities)
    controller_sha=scheduling_controller(source,config['sourceRoot'])
    capsule=Capsule(config['capsuleRoot'],config['manifest'],config['manifestSha256'],config['originalRunRoot'])
    job=capsule.obj('job.json');report=capsule.obj('run/result.json');closure=capsule.obj('closure.json')
    require(job.get('source',{}).get('sha256')==config['sourceManifestSha256'],'job source differs')
    require(job.get('observeBudgetFailures') is True and job.get('diagnosticOnly') is True and job.get('operationMode')=='normal-operation','job diagnostic scope')
    command=job.get('command');require(type(command) is list and command.count('--observe-budget-failures')==1
        and command.count('--operation-mode')==1 and command[command.index('--operation-mode')+1]=='normal-operation','job argv scope')
    require(type(closure) is dict and closure.get('complete') is True and closure.get('running') is False
        and closure.get('ownedChildrenClosed') is True and closure.get('unread')==[] and closure.get('matches')==[]
        and closure.get('controller')==job.get('controller') and closure.get('jobSha256')==capsule.manifest['job.json']['sha256']
        and closure.get('resultSha256')==capsule.manifest['run/result.json']['sha256']
        and type(closure.get('exitCode')) is int and closure['exitCode']==1,'closed original controller/children proof required')
    require(type(job.get('controller')) is dict and job['controller'].get('argv')==command,'controller identity missing/differs')
    controller=job['controller']
    require(type(controller.get('pid')) is int and controller['pid']>0 and type(controller.get('startTime')) is int
        and controller['startTime']>0 and type(controller.get('uid')) is int and controller['uid']>=0
        and controller.get('executable')==command[0] and re.fullmatch(r'[0-9a-f-]{36}',controller.get('bootId','')),'controller identity fields unread')
    require(job['source'].get('scriptSha256')==controller_sha,'job controller pin differs')
    require(job.get('profileSha256')==report.get('profileSha256') and job.get('wireSha256')==report.get('wireSha256'),'job provenance differs')
    require(capsule.manifest.get('profile.json',{}).get('sha256')==job['profileSha256']
        and capsule.manifest.get('wire.json',{}).get('sha256')==job['wireSha256'],'original profile/wire pinned bodies absent')
    require(command.count('--wire-clients')==1 and command.count('--profile')==1,'job input options differ')
    initial_wire=dict(path=command[command.index('--wire-clients')+1],sha256=job['wireSha256'])
    windows=strict_report(report)
    capsule.verify()
    tools=report.get('toolHashes');require(type(tools) is dict and tools,'rig source provenance missing')
    for name,pin in tools.items():
        require(source.get('rig/'+name)==pin,'original rig input differs')
    loaded_helpers(tools,helper_identities)
    host_proof=host_contexts(capsule,job,report,source,helper_identities)
    series=Series('normal-operation')
    require(type(report.get('budgetObservations')) is list and len(report['budgetObservations'])==len(windows),'budget observation scope')
    installed=None;raw_boundaries=[]
    wire=initial_wire
    reference=capsule.obj('run/before-state.json')
    for index,row in enumerate(windows):
        raw,result=child(capsule,row,True,wire,provenance=report);series.add(raw)
        raw_boundaries.append(tuple({name:dict(value=dict(passTotals=copy.deepcopy(sample[name]['value']['passTotals']))) for name in ('pppoe','binding')} for sample in (raw['samples'][0],raw['samples'][-1])))
        require(result['elapsedSeconds']<=row['finishedElapsedSeconds']-row['startedElapsedSeconds'],'window duration exceeds parent bracket')
        require(raw.get('hostContext',{}).get('bootId')==controller['bootId'],'raw host boot differs from original controller')
        raw_state_join(raw,reference)
        current=installed_sources(raw,source)
        if installed is None:installed=current
        else:require(current==installed,'installed source scope changed')
        summary=capsule.obj(capsule.name(row['path'])+'/endurance-summary.json')
        require(summary==series.windows[-1],'saved endurance summary differs')
        expected=duration_observation(raw)
        expected.update(path=row['path'],startedElapsedSeconds=row['startedElapsedSeconds'],finishedElapsedSeconds=row['finishedElapsedSeconds'],
            rawSha256=result['rawSha256'],resultSha256=row['resultSha256'],
            summarySha256=capsule.manifest[capsule.name(row['path'])+'/endurance-summary.json']['sha256'])
        require(report['budgetObservations'][index]==expected,'budget observation does not replay')
        for event in report['activities']:
            if event.get('kind')=='dhcp-renew' and event.get('path')==row['path']+'-renew':
                name=capsule.name(event['path'])+'/raw.json'
                require(name in capsule.manifest,'renewal raw missing')
                wire=dict(path=event['path']+'/raw.json',sha256=capsule.manifest[name]['sha256'])
    metrics=series.report();require(metrics==report.get('metrics'),'cumulative/trend metrics do not replay')
    require(metrics['allWindowsPassed'] is True and metrics['problems']==[],'strict window/gap pass failure')
    resource_view=None
    if 'resourceReview' in report:
        resource_view=replay_resources(report,raw_reader=lambda row:
            capsule.obj(capsule.name(row['path'])+'/raw.json'))
        require(resource_view['policyResourceVerdict']['resourceAccepted'] is True,
            'resource policy or a cumulative prefix failed')
    else:
        require(metrics['trends'] and metrics['resourceGrowthReviewRequired'] is False
            and all(row.get('reviewRequired') is False for row in metrics['trends'].values()),'resource growth review unresolved')
    for name in ('pppoe','binding'):
        outcome=metrics['passes'][name]['outcomes'];require(outcome['completed']>=100 and all(outcome[k]==0 for k in ('unread','errors','clockErrors','overBudget')),'full cumulative pass gate')
    artifact_negative_policy(report,required=True)
    output=run_evidence(capsule,report);labels=checkpoints(report,output);ready=states(capsule,report)
    first_stats=output.order['initial-passes-pppoe-stats']
    require(all(output.order[label]<first_stats for label in artifact_negative_policy(report,True)),'signed artifact checks outside startup order')
    last_stats=max(output.order[label+'-'+name+'-stats'] for label in labels for name in ('pppoe','binding'))
    require(all(output.order[label]>last_stats for label in ('luci-window-watchdog-status','luci-window-watchdog-exited','luci-window-remove-lab-trust','luci-window-restored-file')),'cleanup outside closing order')
    clock_proof=state_clock(report)
    counts,schedule=activities(capsule,report,ready,labels,initial_wire,source)
    joined_counters=counter_join(report,output,raw_boundaries)
    browser_preflight(capsule,report,source)
    luci=report.get('luciWindow');require(type(luci) is dict and all(luci.get(k) is True for k in ('applied','rollbackProved','watchdogExited'))
        and luci.get('watchdogFired') is False,'LuCI restoration incomplete')
    require(output('luci-window-watchdog-status').strip()==b'untouched','watchdog intervened')
    for label in ('luci-window-watchdog-exited','luci-window-remove-lab-trust'):require(output(label)==b'','cleanup command evidence differs')
    restored=capsule.obj('run/luci-window-restored-state.json');before=capsule.obj('run/luci-window-before-state.json')
    traffic_proof(before,restored)
    require(digest(output('luci-window-restored-file'))==luci['originalSha256'],'restored LuCI bytes differ')
    if 'peerProfile' in report:
        checks=report['peerProfile'].get('checks');require(type(checks) is list and checks and checks[-1].get('label')=='final','final peer proof absent')
    loaded_helpers(tools,helper_identities)
    capsule.verify();require(source_check(config['sourceRoot'],config['sourceManifest'],config['sourceManifestSha256'],source_identities)==source,'source closing differs')
    runtime_check(config['runtimePins'],runtime_identities);assessor_check(config['assessorSourcePins'],assessor_identities)
    pinned_read(request,request_sha256,MAX_MANIFEST);require(physical_identity(request)==request_identity,'request closing identity differs')
    value=dict(schema=1,complete=True,resourceStabilityQualified=True,enduranceAccepted=False,performanceAccepted=False,calibrated=False,
        afterFaultAcceptance=False,originalDiagnosticFlagsUnchanged=True,requestSha256=request_sha256,
        evidenceManifestSha256=config['manifestSha256'],sourceManifestSha256=config['sourceManifestSha256'],
        originalResultSha256=capsule.manifest['run/result.json']['sha256'],observedSeconds=report['observedSeconds'],
        windows=len(windows),activities=counts,activitySchedule=schedule,clockProof=clock_proof,joinedCounters=joined_counters,metrics=metrics,
        hostContexts=host_proof,
        runtimePins=config['runtimePins'],assessorSourcePins=config['assessorSourcePins'],
        scope='sampled resource stability evidence for one closed ordinary24h ucode500WAN/1000LAN run; no full endurance/performance/production acceptance')
    if resource_view is not None:
        value.update(policyResourceVerdict=resource_view['policyResourceVerdict'],policyPrefixHistory=resource_view['prefixes'])
    return value


def assess_host_contexts(request,request_sha256):
    """Assess a declared closed smoke capsule with the identical finite replay.

    This API reads only sealed source/evidence and returns no resource, duration,
    performance or endurance qualification. Full assess() keeps those gates.
    """
    request=pathlib.Path(request).absolute();config=decode(pinned_read(request,request_sha256,MAX_MANIFEST))
    request_identity=physical_identity(request)
    required={'schema','capsuleRoot','manifest','manifestSha256','originalRunRoot','sourceRoot','sourceManifest','sourceManifestSha256','runtimePins','assessorSourcePins'}
    require(type(config) is dict and set(config)==required and type(config['schema']) is int and config['schema']==1,'assessment request schema')
    source_ids={};runtime_ids={};assessor_ids={};helpers={}
    runtime_check(config['runtimePins'],runtime_ids);assessor_check(config['assessorSourcePins'],assessor_ids)
    source=source_check(config['sourceRoot'],config['sourceManifest'],config['sourceManifestSha256'],source_ids)
    selected=scheduling_controller(source,config['sourceRoot'])
    capsule=Capsule(config['capsuleRoot'],config['manifest'],config['manifestSha256'],config['originalRunRoot'])
    job=capsule.obj('job.json');report=capsule.obj('run/result.json');closure=capsule.obj('closure.json')
    command=job.get('command');controller=job.get('controller')
    require(job.get('source',{}).get('sha256')==config['sourceManifestSha256']
        and job['source'].get('scriptSha256')==selected and job.get('operationMode')=='normal-operation'
        and type(command) is list and command.count('--operation-mode')==1
        and command[command.index('--operation-mode')+1]=='normal-operation','smoke job source/mode differs')
    require(type(controller) is dict and controller.get('argv')==command
        and type(controller.get('pid')) is int and controller['pid']>0
        and type(controller.get('startTime')) is int and controller['startTime']>0
        and type(controller.get('uid')) is int and controller['uid']>=0
        and controller.get('executable')==command[0] and re.fullmatch(r'[0-9a-f-]{36}',controller.get('bootId','')),'smoke controller identity differs')
    require(type(closure) is dict and closure.get('complete') is True and closure.get('running') is False
        and closure.get('ownedChildrenClosed') is True and closure.get('unread')==[] and closure.get('matches')==[]
        and closure.get('controller')==controller and closure.get('jobSha256')==capsule.manifest['job.json']['sha256']
        and closure.get('resultSha256')==capsule.manifest['run/result.json']['sha256']
        and type(closure.get('exitCode')) is int and closure['exitCode']==0,'closed successful smoke controller proof required')
    require(report.get('operationMode')=='normal-operation' and report.get('requestedLoad')=={'wan':500,'lan':1000}
        and report.get('target')=='bm-scale-s500' and report.get('ssh')=='127.0.0.1:2222'
        and report.get('complete') is True and normal_evidence(report)
        and all(report.get(k) is True for k in ('inputsUnchanged','stateProved','continuousIdentities'))
        and not any(report.get(k) for k in ('error','provenanceError','recoveryError')),'ordinary smoke report failed/partial')
    for key,entry in (('profileSha256','profile.json'),('wireSha256','wire.json')):
        require(job.get(key)==report.get(key)==capsule.manifest.get(entry,{}).get('sha256'),'smoke input provenance differs')
    tools=report.get('toolHashes');require(type(tools) is dict and tools,'smoke rig provenance missing')
    require(all(source.get('rig/'+name)==pin for name,pin in tools.items()),'smoke original rig source differs')
    loaded_helpers(tools,helpers);proof=host_contexts(capsule,job,report,source,helpers)
    require(proof.get('enabled') is True,'declared context smoke was OFF')
    loaded_helpers(tools,helpers);capsule.verify()
    require(source_check(config['sourceRoot'],config['sourceManifest'],config['sourceManifestSha256'],source_ids)==source,'smoke source closing differs')
    runtime_check(config['runtimePins'],runtime_ids);assessor_check(config['assessorSourcePins'],assessor_ids)
    pinned_read(request,request_sha256,MAX_MANIFEST);require(physical_identity(request)==request_identity,'smoke request closing differs')
    return dict(schema=1,complete=True,hostContextsQualified=True,resourceStabilityQualified=False,enduranceAccepted=False,
        performanceAccepted=False,requestSha256=request_sha256,evidenceManifestSha256=config['manifestSha256'],
        sourceManifestSha256=config['sourceManifestSha256'],hostContexts=proof,
        scope='one closed ordinary host-context smoke capsule; no24h/resource/performance acceptance')


def checked_file(path,pin,identities,name):
    require(SHA.fullmatch(pin or '') is not None,'file SHA256 required')
    _,identity,checksum=physical_read(path.absolute(),MAX_JSON,retain=False)
    require(checksum==pin,'pinned executable/helper changed: '+name)
    require(name not in identities or identities[name]==identity,'executable/helper identity changed: '+name)
    identities[name]=identity


def runtime_check(pins,identities):
    require(type(pins) is dict and 1<=len(pins)<=128,'explicit bounded runtime pins required')
    required={str(pathlib.Path(sys.executable).resolve())}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name and name.endswith(('.so','.pyd')):required.add(str(pathlib.Path(name).resolve()))
    require(required<=set(pins),'Python/native extension runtime pins missing')
    for name,pin in pins.items():
        require(isinstance(name,str) and pathlib.Path(name).is_absolute() and str(pathlib.Path(name).absolute())==name,'absolute runtime path required')
        checked_file(pathlib.Path(name),pin,identities,name)


def assessor_check(pins,identities):
    require(type(pins) is dict and set(pins)=={'resource_assessment.py','assess-resource-observation.py'},'exact assessor source pins required')
    for name,pin in pins.items():checked_file(pathlib.Path(__file__).with_name(name),pin,identities,name)


def loaded_helpers(tools,identities=None):
    if identities is None:identities={}
    if '@opening' not in identities:
        opening={}
        for name in tools:
            if not name.startswith('test_') and re.fullmatch(r'[A-Za-z0-9_.-]+\.py',name):
                _,identity,checksum=physical_read(pathlib.Path(__file__).parent/name,MAX_JSON,retain=False)
                opening[name]=(identity,checksum)
        identities['@opening']=opening
    helper_names={'measure-vm.py'}
    for module in tuple(sys.modules.values()):
        file=getattr(module,'__file__',None)
        if file and pathlib.Path(file).absolute().parent==pathlib.Path(__file__).absolute().parent:
            helper_names.add(pathlib.Path(file).name)
    for name in helper_names-{'resource_assessment.py','assess-resource-observation.py'}:
        if name.startswith('test_'):continue
        require(name in tools,'loaded assessor helper absent from original source: '+name)
        require(name in identities['@opening'] and identities['@opening'][name][1]==tools[name],
            'loaded helper opening pin differs from original: '+name)
        identities.setdefault(name,identities['@opening'][name][0])
        checked_file(pathlib.Path(__file__).parent/name,tools[name],identities,name)


def installed_sources(raw,source):
    text=raw.get('installedSourceHashes');require(isinstance(text,str) and text,'installed source evidence missing')
    expected={}
    for name,pin in source.items():
        if '/files/usr/share/ucode/bm/' in name and name.endswith('.uc'):
            target=name.split('/files',1)[1]
            require(target not in expected or expected[target]==pin,'ambiguous installed source path');expected[target]=pin
    actual={}
    for line in text.splitlines():
        match=re.fullmatch(r'([0-9a-f]{64})  (/usr/share/ucode/bm/[^\s]+\.uc)',line)
        require(match is not None and match[2] not in actual,'installed source hash schema/duplicate')
        actual[match[2]]=match[1]
    require(actual==expected and actual,'installed full module body differs from frozen source')
    return actual


def hash_rows(text):
    require(isinstance(text,str) and text,'hash rows unread')
    result={}
    for line in text.splitlines():
        row=re.fullmatch(r'([0-9a-f]{64})  (/[^\s]+)',line)
        require(row is not None and row[2] not in result,'hash rows malformed/duplicate')
        result[row[2]]=row[1]
    return result


def raw_state_join(raw,state):
    snapshot=state['snapshot']
    require(raw.get('guestBootId')==snapshot['boot'].strip(),'raw/state boot differs')
    for name,key in (('installedSourceHashes','module'),('configurationHashes','config')):
        observed=hash_rows(raw.get(name));full=hash_rows(snapshot[key])
        require(all(full.get(path)==pin for path,pin in observed.items()),'raw/state source/config differs')
    platform=hash_rows(snapshot['firmware'])
    for path,pin in hash_rows(snapshot['networkInit']).items():
        require(path not in platform or platform[path]==pin,'state platform hash ambiguity');platform[path]=pin
    require(all(platform.get(path)==pin for path,pin in hash_rows(raw.get('platformSourceHashes')).items()),'raw/state platform source differs')
    require(raw.get('installedPackages')==snapshot['packages'] and raw.get('nativeModuleHash')==snapshot['native'].strip(),'raw/state packages/native differs')
    require({process_identity(row) for row in raw['cpuBefore']}==set(daemon_identities(state['daemons']).values()),'raw/state daemon generations differ')
    platform={process_identity(row) for name in ('netifd','ubusd') for row in raw['platformLimitsBefore'][name]['processes']}
    require(platform==set(platform_identities(state['platform']).values()),'raw/state platform generations differ')
