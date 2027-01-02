"""Verify the scoped RADIUS compiler and decision table without a live network."""

import copy
import unittest
from dataclasses import replace

from lanrith.compiler import render
from lanrith.compiler.radius import observation, radius
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.radius.decision import Decision, PortProof, Response, decide, remember
from tests.support.radius.declarations import declaration, scoped


class ScopedAdmissionTests(unittest.TestCase):
    """Exercise fixed and dynamic placement with independent reject and outage settings."""

    def setUp(self) -> None:
        """Resolve a switch and an AP, each with two distinct policies."""
        self.value = render.normalize(scoped())
        self.scopes = radius.manifest(self.value)['scopes']

    def test_generated_contract_has_no_directory_dependency(self) -> None:
        """A proxy and accounting continue to work in a router without the firewall agent."""
        files = radius.render(self.value)
        site = files['etc/freeradius/3.0/sites-enabled/default']

        self.assertNotIn('ldap', site)
        self.assertNotIn('router-policy', site)
        self.assertIn('Proxy-To-Realm', site)
        self.assertIn('lanrith_receipt', site)
        self.assertEqual(self.scopes['camera']['on_upstream_reject'], 'reject')
        self.assertEqual(self.scopes['camera']['placement'], 'dynamic')
        self.assertFalse(self.scopes['wifi-guest']['outage_cache'])
        self.assertEqual(
            self.scopes['fixed']['links']['devices'], {'interface': 'lan.22', 'parent': 'lan'}
        )

    def test_accounting_correlation_is_a_nas_capability(self) -> None:
        """Only explicitly selected senders receive a second correlation field."""
        site = 'etc/freeradius/3.0/sites-enabled/default'
        baseline = radius.render(self.value)[site]
        self.assertNotIn('Tmp-Integer-9 := 1', baseline)
        for name in ('wired-switch', 'wireless'):
            with self.subTest(client=name):
                owner = scoped()
                client = owner['identity']['radius']['clients'][name]
                client['accounting_correlation'] = 'class'
                self.assertEqual(radius.render(render.normalize(owner))[site], baseline)

                client['accounting_correlation'] = 'reply_username'
                value = render.normalize(owner)
                generated = radius.render(value)[site]
                expected = f'if ("%{{client:shortname}}" == "{name}")'
                self.assertEqual(generated.count(expected), 2)
                self.assertEqual(generated.count('Tmp-Integer-9 := 1'), 2)
                self.assertEqual(generated.count('User-Name := "lr1-%{control:Tmp-String-4}"'), 2)
                self.assertEqual(radius.manifest(value)['scopes'], self.scopes)

    def test_accounting_correlation_rejects_unrecognized_or_legacy_options(self) -> None:
        """Do not ignore a selected capability or accept a station-only match."""
        for make, mode in [
            (declaration, 'reply_username'),
            (scoped, 'station'),
            (scoped, ''),
            (scoped, True),
            (scoped, None),
        ]:
            owner = make()
            owner['identity']['radius']['clients']['wireless']['accounting_correlation'] = mode
            with self.subTest(source=make.__name__, mode=mode), self.assertRaises(ReleaseError):
                render.normalize(owner)

    def test_keep_proxy_state_on_the_client_hop(self) -> None:
        """Only the local server needs the sender's ordered Proxy-State attributes."""
        files = radius.render(self.value)
        prefix = 'etc/freeradius/3.0/'
        site = files[prefix + 'sites-enabled/default']
        request = files[prefix + 'mods-config/attr_filter/lanrith_request']
        reply = files[prefix + 'mods-config/attr_filter/lanrith_reply']

        self.assertIn(
            'lanrith_request_filter', site.split('pre-proxy {')[1].split('post-proxy {')[0]
        )
        self.assertNotIn('request:Proxy-State', site)
        for attributes in (request, reply):
            self.assertNotIn('Proxy-State', attributes)
            self.assertIn('Message-Authenticator =* ANY', attributes)

    def test_placement_and_final_decision_are_independent_of_the_medium(self) -> None:
        """The same scope works on a port and on the same SSID from two APs."""
        owner = scoped()
        service = owner['identity']['radius']
        service['clients']['second'] = dict(
            service['clients']['wireless'], address='192.168.10.50', credential='second_ap'
        )
        common = {'networks': ['devices']}
        service['admission']['scopes'] = {
            'port': {**common, 'nas': 'wired-switch', 'port': 5},
            'east': {**common, 'nas': 'wireless', 'ssid': 'Devices'},
            'west': {**common, 'nas': 'second', 'ssid': 'Devices'},
        }

        for local in (False, True):
            if local:
                for entry in service['admission']['scopes'].values():
                    entry.update(
                        on_upstream_reject='accept_local',
                        default_placement='network',
                        default_network='devices',
                    )
            policies = radius.manifest(render.normalize(owner))['scopes']
            rejected = Decision('local_default', 22) if local else Decision()
            for name, policy in policies.items():
                for response, expected in [
                    (Response('accept', 22), Decision('upstream', 22)),
                    (Response('accept', 1), Decision()),
                    (Response('reject'), rejected),
                    (Response('timeout'), Decision()),
                    (Response('challenge'), Decision()),
                    (Response('invalid'), Decision()),
                ]:
                    with self.subTest(name=name, local=local, response=response):
                        self.assertEqual(decide(policy, response, None, None, 0), expected)

    def test_invalid_combinations(self) -> None:
        """No missing or ambiguous selector may select a more permissive service."""
        for scope, change in [
            ('camera', {'port': 6}),
            ('camera', {'ssid': 'Camera'}),
            ('camera', {'expected_network': 'devices'}),
            ('camera', {'on_upstream_reject': 'accept_local'}),
            ('fixed', {'default_placement': 'network', 'default_network': 'devices'}),
            ('fixed', {'expected_network': 'absent'}),
            ('fixed', {'allow_nas_default': True}),
            ('wifi-camera', {'ssid': 'Guest'}),
            ('wifi-camera', {'outage_cache': True}),
            ('wifi-guest', {'default_network': 'absent'}),
            ('wifi-guest', {'port': 5}),
            ('wifi-guest', {'networks': ['devices', 'devices']}),
            ('wifi-guest', {'nas': 'unknown'}),
        ]:
            owner = scoped()
            owner['identity']['radius']['admission']['scopes'][scope].update(change)
            with self.subTest(scope=scope, change=change), self.assertRaises(ReleaseError):
                render.normalize(owner)
        owner = scoped()
        del owner['identity']['radius']['admission']['scopes']['wifi-camera']['ssid']
        with self.assertRaises(ReleaseError):
            render.normalize(owner)

    def test_literal_and_prefixed_ssids_cannot_select_different_policies(self) -> None:
        """Reject both prefix spellings regardless of the order of the scopes."""
        for prefix in ['02-00-00-00-00-01:', '02:00:00:00:00:01:']:
            for first, second in [('wifi-camera', 'wifi-guest'), ('wifi-guest', 'wifi-camera')]:
                owner = scoped()
                rules = owner['identity']['radius']['admission']['scopes']
                rules[first]['ssid'] = prefix + rules[second]['ssid']

                with self.subTest(prefix=prefix, first=first), self.assertRaises(ReleaseError):
                    render.normalize(owner)

        owner = scoped()
        rules = owner['identity']['radius']['admission']['scopes']
        rules['wifi-camera']['ssid'] = 'ordinary-literal!:Guest'
        render.normalize(owner)

    def test_fixed_strips_dynamic_requires_and_only_reject_can_admit_locally(self) -> None:
        """Malformed positives, challenges and cold timeouts cannot invoke the local service."""
        fixed = self.scopes['fixed']
        unspecified = self.scopes['wifi-camera']
        dynamic = self.scopes['wifi-guest']
        for scope in self.scopes.values():
            for response in [
                Response('challenge'),
                Response('timeout'),
                Response('invalid'),
                Response('accept', 0),
                Response('accept', 4095),
            ]:
                self.assertEqual(decide(scope, response, None, None, 0), Decision())

        self.assertEqual(decide(fixed, Response('accept'), None, None, 0), Decision('upstream'))
        self.assertEqual(decide(fixed, Response('accept', 22), None, None, 0), Decision('upstream'))
        self.assertEqual(decide(fixed, Response('accept', 1), None, None, 0), Decision())
        self.assertEqual(
            decide(unspecified, Response('accept', 4094), None, None, 0), Decision('upstream')
        )
        self.assertEqual(
            decide(fixed, Response('reject', 1), None, None, 0), Decision('local_default')
        )
        self.assertEqual(decide(dynamic, Response('accept'), None, None, 0), Decision())
        self.assertEqual(
            decide(dynamic, Response('accept', 22), None, None, 0), Decision('upstream', 22)
        )
        self.assertEqual(decide(dynamic, Response('accept', 80), None, None, 0), Decision())
        self.assertEqual(
            decide(dynamic, Response('reject', 1), None, None, 0), Decision('local_default', 22)
        )
        nas = {**dynamic, 'default_placement': 'nas', 'allow_nas_default': True}
        del nas['default_network']
        self.assertEqual(decide(nas, Response('accept'), None, None, 0), Decision('upstream'))
        self.assertEqual(decide(nas, Response('reject'), None, None, 0), Decision('local_default'))

    def test_unavailable_network_never_relaxes_a_declared_constraint(self) -> None:
        """Missing network references block only the affected scope."""
        for name in ['fixed', 'wifi-guest']:
            scope = copy.deepcopy(self.scopes[name])
            del scope['networks']['devices']
            for result in ['accept', 'reject', 'timeout']:
                self.assertFalse(decide(scope, Response(result), None, None, 0).accepted)

    def test_wired_cache_hard_cutoffs_and_fixed_proof_at_both_ends(self) -> None:
        """The earlier upstream session limit or 300 seconds ends all reuse."""
        fixed = self.scopes['fixed']
        proof = PortProof('devices', 'revision-1', 400_000)
        ok = Response('accept', 22)
        timeout = Response('timeout')
        accepted = Decision('upstream')
        self.assertIsNone(remember(fixed, ok, accepted, None, 0))
        cached = remember(fixed, ok, accepted, proof, 0)

        self.assertEqual(decide(fixed, timeout, cached, proof, 299_999), Decision('outage_cache'))
        self.assertFalse(decide(fixed, timeout, cached, proof, 300_000).accepted)
        for unavailable in [
            None,
            replace(proof, incarnation='changed'),
            replace(proof, network='home'),
            replace(proof, valid_until_ms=1),
        ]:
            self.assertFalse(decide(fixed, timeout, cached, unavailable, 1).accepted)

        dynamic = self.scopes['camera']
        bounded = remember(dynamic, Response('accept', 22, 45), Decision('upstream', 22), None, 0)
        self.assertEqual(
            decide(dynamic, timeout, bounded, None, 44_999), Decision('outage_cache', 22)
        )
        self.assertEqual(decide(dynamic, timeout, bounded, None, 45_000), Decision())
        self.assertEqual(decide(fixed, timeout, bounded, proof, 1), Decision())
        for ineligible in [
            Decision('upstream'),
            Decision('local_default', 22),
            Decision('outage_cache', 22),
        ]:
            self.assertIsNone(remember(dynamic, ok, ineligible, None, 1))

    def test_reply_observation_is_optional_and_local(self) -> None:
        """Only wired caching needs evidence that the upstream was silent."""
        files = radius.render(self.value)
        service = files[observation.UNITS + observation.SERVICE]
        socket = files[observation.UNITS + observation.SOCKET]
        counter = observation.counter(self.value)

        self.assertIn('StandardInput=null', service)
        self.assertIn('StandardOutput=socket', service)
        self.assertIn('DynamicUser=yes', service)
        self.assertIn('list counter inet lanrith radius_upstream_seen', service)
        self.assertIn('SocketGroup=freerad', socket)
        self.assertIn('SocketMode=0660', socket)
        self.assertIn('udp sport 1812 counter name radius_upstream_seen', ' '.join(counter))

        owner = scoped()
        for scope in owner['identity']['radius']['admission']['scopes'].values():
            scope.pop('outage_cache', None)
        normal = render.normalize(owner)
        files = radius.render(normal)

        self.assertEqual(observation.counter(normal), [])
        service = files[observation.UNITS + observation.LINK_SERVICE]
        socket = files[observation.UNITS + observation.LINK_SOCKET]
        proxy = files['etc/systemd/system/freeradius.service.d/65-lanrith-scopes.conf']
        self.assertIn('Wants=' + observation.LINK_SERVICE, proxy)
        self.assertIn('After=' + observation.LINK_SERVICE, proxy)
        self.assertNotIn('NetworkNamespacePath=', service)
        self.assertIn('DynamicUser=yes', service)
        self.assertIn('CapabilityBoundingSet=\n', service)
        self.assertIn('IPAddressDeny=any', service)
        self.assertIn('SocketGroup=freerad', socket)
        self.assertIn('SocketMode=0660', socket)
        self.assertNotIn(observation.UNITS + observation.SERVICE, files)
        self.assertNotIn(observation.UNITS + observation.SOCKET, files)
        self.assertNotIn('Tmp-Integer-8 := 1', files['etc/freeradius/3.0/sites-enabled/default'])
