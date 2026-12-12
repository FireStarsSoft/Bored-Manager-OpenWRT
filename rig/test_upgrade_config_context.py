"""Exercise original restore composition and actual context failure branches."""
import copy
import hashlib
import unittest
from upgrade_config_context import ConfigContext,ACTION_DOMAINS,PACKAGES,config_rows
from test_upgrade_fixture import profile
from upgrade_fixture import environment


def baseline():
    names=[*PACKAGES,*('other%d'%i for i in range(10))]
    return dict(bootId='fixedboot',hostname='bm-upgrade-acceptance',firmware=[dict(path='fixed',sha256='a'*64)],
        configs=[dict(path='/etc/config/'+name,sha256=hashlib.sha256(name.encode()).hexdigest(),
            identity=dict(type='file',dev=dict(major=254,minor=2),inode=10+i,uid=0,gid=0,mode=384,
                          nlink=1,size=100,mtime=100,ctime=100)) for i,name in enumerate(names)])


def sections():
    return {p:{'main':{'.name':'main','.type':'settings','.anonymous':False,'original':'unchanged'}} for p in PACKAGES}


def actions():
    return [dict(id=id,package=p,additions={name:{'.name':name,'.type':'owned','.anonymous':False,
        'value':'declared'} for name in sorted(names)}) for id,p,names in ACTION_DOMAINS]


def restore_expected():
    return dict(allowed={name:[dict(sha256=row['sha256'],mode=384,size=100)] for name,row in config_rows(baseline()).items()},
                original={'fixed':'original'},backup='/tmp/fixed-backup',backupSha256='b'*64,directory={'fixed':'native'})


def observed(context,index):
    census=baseline()
    for row in census['configs']:
        name=row['path'].removeprefix('/etc/config/')
        if name in context.touched:
            row['identity'].update(inode=row['identity']['inode']+100,size=123,mtime=110,ctime=110)
            row['sha256']=hashlib.sha256((name+str(index)).encode()).hexdigest()
    value=copy.deepcopy(context.states[index])
    return census,value,{name:row for name,row in config_rows(census).items() if name in PACKAGES}


class UpgradeConfigContextTests(unittest.TestCase):
    def context(self):return ConfigContext(environment(profile()),baseline(),sections(),actions(),restore_expected())

    def test_passive_wan_name_is_owned_in_the_existing_first_commit_and_never_adopted(self):
        self.assertEqual(ACTION_DOMAINS[0],('lan-network','network',{'rig241_lan','rig241_wan_device'}))
        context=self.context();self.assertEqual(len(context.actions),8)
        self.assertEqual(set(context.states[1]['network'])-set(context.states[0]['network']),
            {'rig241_lan','rig241_wan_device'})
        for name in ('rig241_lan','rig241_wan_device'):
            current=sections();current['network'][name]={'.name':name,'.type':'device','.anonymous':False,'name':'foreign'}
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'no existing section adoption'):
                ConfigContext(environment(profile()),baseline(),current,actions(),restore_expected())
        self.assertEqual(context.sections,sections())

    def test_full_completed_setup_binds_exact_bodies_without_baseline_adoption(self):
        context=self.context();before=copy.deepcopy(context.baseline)
        for action in actions():context.intent(action['id'])
        census,value,pins=observed(context,len(actions()));receipt=context.accept(census,value,pins=pins)
        self.assertEqual(receipt['prefix'],len(actions()));expected=context.restore_expected()
        self.assertEqual(context.baseline,before)
        self.assertEqual(expected['original'],restore_expected()['original'])
        self.assertEqual(expected['backupSha256'],'b'*64)
        self.assertEqual(len(expected['allowed']['network']),2)
        census['configs'][0]['identity']['inode']+=1
        self.assertNotEqual(context.accepted['census'],census)

    def test_every_declared_partial_prefix_restores_only_after_exact_readback(self):
        for index in range(len(actions())+1):
            with self.subTest(prefix=index):
                context=self.context()
                for action in actions()[:min(index+1,len(actions()))]:context.intent(action['id'])
                census,value,pins=observed(context,index)
                context.accept(census,value,pins=pins)
                self.assertIsNotNone(context.restore_expected())

    def test_foreign_or_unproven_partial_semantics_and_wrong_native_body_join_refuse(self):
        context=self.context()
        for action in actions():context.intent(action['id'])
        census,value,pins=observed(context,len(actions()))
        for mutate in (lambda v:v['network']['main'].update(original='foreign'),
                       lambda v:v['network'].update(foreign={'.name':'foreign','.type':'interface','.anonymous':False}),
                       lambda v:v['network']['rig241_lan'].update(value='unexpected'),
                       lambda v:v['network'].pop('bmd_rig241_102')):
            bad=copy.deepcopy(value);mutate(bad)
            with self.assertRaises(ValueError):context.accept(census,bad,pins=pins)
        bad=copy.deepcopy(pins);bad['network']['sha256']='f'*64
        with self.assertRaises(ValueError):context.accept(census,value,pins=bad)

    def test_unrelated_config_firmware_mode_uid_type_and_name_drift_refuse(self):
        context=self.context()
        for action in actions():context.intent(action['id'])
        good,value,_=observed(context,len(actions()))
        for mutate in (lambda c:c['configs'][-1]['identity'].update(ctime=999),
                       lambda c:c['configs'][0]['identity'].update(mode=420),
                       lambda c:c['configs'][0]['identity'].update(uid=False),
                       lambda c:c['configs'][0]['identity'].update(type='symlink'),
                       lambda c:c['configs'].pop(),lambda c:c.update(bootId='foreign'),
                       lambda c:c['firmware'][0].update(sha256='f'*64)):
            bad=copy.deepcopy(good);mutate(bad)
            pins={n:r for n,r in config_rows(bad).items() if n in PACKAGES}
            with self.assertRaises(ValueError):context.accept(bad,value,pins=pins)

    def test_future_action_and_arbitrary_domain_never_become_ownership(self):
        context=self.context();census,value,pins=observed(context,len(actions()))
        with self.assertRaises(ValueError):context.accept(census,value,pins=pins)
        with self.assertRaises(ValueError):context.intent('pool-record')
        with self.assertRaises(ValueError):context.restore_expected()
        bad=actions();bad[0]['additions']['rig241_unknown']=bad[0]['additions'].pop('rig241_lan')
        with self.assertRaises(ValueError):ConfigContext(environment(profile()),baseline(),sections(),bad,restore_expected())

    def test_known_instance_then_pool_removal_prefixes_are_finite(self):
        context=self.context()
        for action in actions():context.intent(action['id'])
        census,value,pins=observed(context,len(actions()));context.accept(census,value,pins=pins)
        with self.assertRaises(ValueError):context.cleanup_intent('pool')
        context.cleanup_intent('instance')
        context.accept(census,context.cleanup_states[-1],pins=pins)
        context.cleanup_intent('pool')
        for state in context.cleanup_states:context.accept(census,state,pins=pins)
        self.assertEqual(context.cleanup_states[-1],context.states[3])
        with self.assertRaises(ValueError):context.cleanup_intent('pool')

    def test_restore_program_contains_original_algorithm_verbatim_after_native_cas(self):
        from package_idle_upgrade import CONFIG_RESTORE
        context=self.context();census,value,pins=observed(context,0)
        context.accept(census,value,pins=pins)
        program=context.restore_program(CONFIG_RESTORE)
        self.assertTrue(program.endswith(CONFIG_RESTORE))
        self.assertIn('exact accepted native row',program)
        self.assertIn('accepted body/native closing',program)
        self.assertIn('full names',program)

    def test_source_created_timestamp_is_bound_once_without_rewriting_actual_rows(self):
        declared=actions();declared[3]['additions']['rig241']['created']='100'
        context=ConfigContext(environment(profile()),baseline(),sections(),declared,restore_expected(),created_after=100)
        for action in declared:context.intent(action['id'])
        census,value,pins=observed(context,len(actions()))
        value['bm_pppoe']['rig241']['created']='101'
        context.accept(census,value,pins=pins,observed_time=110)
        self.assertEqual(context.accepted['sections']['bm_pppoe']['rig241']['created'],'101')
        self.assertEqual(context.actions[3]['additions']['rig241']['created'],'100')
        for created,now in (('99',110),('111',110),('102',110),('101',701),('101',True)):
            bad=copy.deepcopy(value);bad['bm_pppoe']['rig241']['created']=created
            with self.assertRaises(ValueError):context.accept(census,bad,pins=pins,observed_time=now)


if __name__=='__main__':unittest.main()
