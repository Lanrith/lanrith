"""Apply one validated NAS scope to an authenticated proxy response."""

from dataclasses import dataclass

CACHE_SECONDS = 300
MAX_VLAN = 4094
MAX_SESSION_SECONDS = 4_294_967_295


@dataclass(frozen=True)
class Response:
    """Record trusted upstream attributes after local integrity and cardinality checks."""

    result: str
    vlan: int | None = None
    session_limit_s: int | None = None


@dataclass(frozen=True)
class Decision:
    """Distinguish admission provenance from the final VLAN override."""

    source: str = ''
    vlan: int | None = None

    @property
    def accepted(self) -> bool:
        """Return the final response independently of the upstream result."""
        return bool(self.source)


@dataclass(frozen=True)
class PortProof:
    """Represent independently verified current fixed-port configuration."""

    network: str
    incarnation: str
    valid_until_ms: int


@dataclass(frozen=True)
class Cached:
    """Bound the prior wired admission to one scope, device and original cutoff."""

    vlan: int | None
    network: str
    incarnation: str
    end_ms: int
    link_version: str


def _current(scope: dict, proof: PortProof | None, now_ms: int) -> bool:
    return bool(
        proof
        and proof.network in scope['networks']
        and proof.incarnation
        and now_ms < proof.valid_until_ms
        and scope.get('expected_network', proof.network) == proof.network
    )


def _usable(scope: dict) -> bool:
    assigned = scope.get('default_placement') == 'network'
    return ('expected_network' not in scope or scope['expected_network'] in scope['networks']) and (
        not assigned or bool(scope['networks'].get(scope.get('default_network')))
    )


def _remote(scope: dict, response: Response) -> Decision:
    vlan = response.vlan
    if vlan is not None and not 1 <= vlan <= MAX_VLAN:
        return Decision()
    if scope['placement'] == 'fixed':
        if (
            vlan is not None
            and 'expected_network' in scope
            and scope['networks'][scope['expected_network']] != vlan
        ):
            return Decision()
        return Decision('upstream')

    if vlan is None and scope.get('allow_nas_default', False):
        return Decision('upstream')
    if vlan and vlan in scope['networks'].values():
        return Decision('upstream', vlan)
    return Decision()


def _local(scope: dict) -> Decision:
    if scope['on_upstream_reject'] != 'accept_local':
        return Decision()
    if scope['placement'] == 'fixed' or scope.get('default_placement') == 'nas':
        return Decision('local_default')
    if scope.get('default_placement') == 'network':
        return Decision('local_default', scope['networks'][scope['default_network']])
    return Decision()


def _cacheable(scope: dict) -> bool:
    return scope['outage_cache'] and scope['kind'] == 'wired_mab' and 'port' in scope


def _reuse(scope: dict, cached: Cached | None, proof: PortProof | None, now_ms: int) -> Decision:
    if not _cacheable(scope) or not cached or now_ms >= cached.end_ms:
        return Decision()
    if cached.link_version != scope.get('versions', {}).get(cached.network, ''):
        return Decision()
    if scope['placement'] == 'fixed':
        if (
            proof
            and _current(scope, proof, now_ms)
            and proof.network == cached.network
            and proof.incarnation == cached.incarnation
            and cached.vlan is None
        ):
            return Decision('outage_cache')
        return Decision()
    if cached.vlan and scope['networks'].get(cached.network) == cached.vlan:
        return Decision('outage_cache', cached.vlan)
    return Decision()


def decide(
    scope: dict, response: Response, cached: Cached | None, proof: PortProof | None, now_ms: int
) -> Decision:
    """Apply reject policy only to a correlated upstream rejection."""
    if not _usable(scope):
        return Decision()
    if response.result == 'accept':
        return _remote(scope, response)
    if response.result == 'reject':
        return _local(scope)
    if response.result == 'timeout':
        return _reuse(scope, cached, proof, now_ms)
    return Decision()


def remember(
    scope: dict, response: Response, decision: Decision, proof: PortProof | None, now_ms: int
) -> Cached | None:
    """Store no local admissions, cache hits or NAS defaults."""
    if not _cacheable(scope) or decision.source != 'upstream' or response.result != 'accept':
        return None
    duration = CACHE_SECONDS
    if response.session_limit_s is not None:
        duration = min(duration, response.session_limit_s)
    end = now_ms + duration * 1000
    versions = scope.get('versions', {})
    if scope['placement'] == 'fixed' and proof and _current(scope, proof, now_ms):
        return Cached(None, proof.network, proof.incarnation, end, versions.get(proof.network, ''))
    if decision.vlan:
        for network, vlan in scope['networks'].items():
            if vlan == decision.vlan:
                return Cached(vlan, network, '', end, versions.get(network, ''))
    return None
