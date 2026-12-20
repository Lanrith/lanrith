"""Bake the networkd links and private IP batches for a service namespace."""

import hashlib
import ipaddress
import json
import re
import shlex

VPP_LINK_NAMES = 5
IPV4 = 4
IPV6 = 6


def link_mac(name: str) -> str:
    """Give each generated veth endpoint a stable locally administered address."""
    return '02:' + hashlib.sha256(('lanrith:veth:' + name).encode()).digest()[:5].hex(':')


def veth_files(host: str, peer: str, *, runtime_link_local: bool = True) -> dict[str, str]:
    """Let networkd create the pair and the namespace runtime activate both ends."""
    directory = 'etc/systemd/network/05-lanrith-'
    files = {
        directory + host + '.netdev': (
            f'[NetDev]\nKind=veth\nName={host}\nMACAddress={link_mac(host)}\n'
            f'[Peer]\nName={peer}\nMACAddress={link_mac(peer)}\n'
        )
    }
    # Avoid conflicting ownership of the core service pair's explicit
    # link-local addresses. VPP still needs automatic addressing disabled.
    settings = (
        '[Link]\nUnmanaged=yes\n'
        if runtime_link_local
        else '[Link]\nActivationPolicy=manual\nRequiredForOnline=no\n'
        '[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n'
        'ConfigureWithoutCarrier=no\nKeepConfiguration=yes\n'
    )
    for name in (host, peer):
        files[directory + name + '.network'] = (
            f'[Match]\nName={name}\nMACAddress={link_mac(name)}\nKind=veth\n' + settings
        )
    return files


def _vpp_profile(text: str) -> dict[str, str]:
    """Read literal network assignments from the signed integration profile."""
    keys = {
        'service_namespace',
        'service_host_link',
        'service_namespace_link',
        'vpp_service_host_veth',
        'vpp_service_namespace_peer',
        'ipv4_client_subnets',
    }
    for family in ('4', '6'):
        keys.update(
            'service_ipv' + family + suffix
            for suffix in (
                '_host_cidr',
                '_namespace_cidr',
                '_host_address',
                '_namespace_address',
                '_addresses',
                '_prefix',
            )
        )
        keys.add(f'vpp_service_ipv{family}_namespace_cidr')
    values = {}
    for line in text.splitlines():
        match = re.fullmatch(r'\s*(?:export\s+)?lanrith_(\w+)=(.*)', line)
        if match is None or match[1] not in keys:
            continue
        parts = shlex.split('value=' + match[2], comments=True)
        if len(parts) != 1 or match[1] in values or '%' in parts[0]:
            msg = 'VPP service settings must be unique literal assignments.'
            raise ValueError(msg)
        values[match[1]] = parts[0].removeprefix('value=')
    if set(values) != keys:
        msg = 'The signed VPP integration is missing service namespace settings.'
        raise ValueError(msg)
    return values


def vpp_network(text: str) -> dict[str, str]:
    """Compile both VPP service pairs, addresses, static neighbors and routed client subnets."""
    c = _vpp_profile(text)
    namespace, host, peer, vhost, vpeer = (
        c[key]
        for key in (
            'service_namespace',
            'service_host_link',
            'service_namespace_link',
            'vpp_service_host_veth',
            'vpp_service_namespace_peer',
        )
    )
    names = {namespace, host, peer, vhost, vpeer}
    if len(names) != VPP_LINK_NAMES or any(
        not re.fullmatch(r'[a-z][a-z0-9-]{0,14}', n) for n in names
    ):
        msg = 'VPP service namespace and links require distinct interface names.'
        raise ValueError(msg)
    host_batch, peer_batch, dad = [], [], []
    for version in (IPV4, IPV6):
        prefix = f'service_ipv{version}_'
        addr = ipaddress.IPv4Address if version == IPV4 else ipaddress.IPv6Address
        iface = ipaddress.IPv4Interface if version == IPV4 else ipaddress.IPv6Interface
        network = ipaddress.IPv4Network if version == IPV4 else ipaddress.IPv6Network
        host_ip, peer_ip = (addr(c[prefix + side + '_address']) for side in ('host', 'namespace'))
        host_cidr, peer_cidr, vpp_cidr = (
            iface(c[key])
            for key in (
                prefix + 'host_cidr',
                prefix + 'namespace_cidr',
                f'vpp_service_ipv{version}_namespace_cidr',
            )
        )
        if (
            host_cidr.ip != host_ip
            or peer_cidr.ip != peer_ip
            or host_cidr.network != peer_cidr.network
        ):
            msg = 'VPP service next hops must match the connected host and namespace addresses.'
            raise ValueError(msg)
        addresses = [addr(item) for item in c[prefix + 'addresses'].split()]
        host_batch.append(f'address add {host_cidr} dev {host}')
        peer_batch.extend(
            [f'address add {peer_cidr} dev {peer}', f'address add {vpp_cidr} dev {vpeer}']
        )
        peer_batch.extend(f'address add {a}/{a.max_prefixlen} dev lo' for a in addresses)
        if version == IPV6:
            for inside, name, group in (
                (False, host, [host_ip]),
                (True, peer, [peer_ip]),
                (True, vpeer, [vpp_cidr.ip]),
                (True, 'lo', addresses),
            ):
                dad.append([inside, name, [str(a) for a in group]])
        host_batch.extend(
            (
                f'link set dev {host} up',
                f'route replace {network(c[prefix + "prefix"])} via {peer_ip} dev {host}',
            )
        )
    host_batch.extend(
        [
            f'link set dev {vhost} up',
            (
                f'neigh replace {c["service_ipv6_namespace_address"]} lladdr {link_mac(peer)} '
                f'dev {host} nud permanent'
            ),
        ]
    )
    peer_batch.extend([f'link set dev {name} up' for name in ('lo', peer, vpeer)])
    peer_batch.append(
        f'neigh replace {c["service_ipv6_host_address"]} lladdr {link_mac(host)} '
        f'dev {peer} nud permanent'
    )
    peer_batch.extend(
        f'route replace {ipaddress.IPv4Network(net)} via {c["service_ipv4_host_address"]} '
        f'dev {peer}'
        for net in c['ipv4_client_subnets'].split()
    )
    directory = 'etc/lanrith/vpp-service-network'
    plane = {
        'namespace': namespace,
        'host_link': host,
        'service_link': peer,
        'macs': [link_mac(host), link_mac(peer)],
        'additional_pairs': [{'names': [vhost, vpeer], 'macs': [link_mac(vhost), link_mac(vpeer)]}],
        'dad': dad,
        'network_directory': '/' + directory,
        'firewall': '/' + directory + '/forward.nft',
    }
    return {
        **veth_files(host, peer, runtime_link_local=False),
        **veth_files(vhost, vpeer, runtime_link_local=False),
        directory + '/host.ip': '\n'.join(host_batch) + '\n',
        directory + '/peer.ip': '\n'.join(peer_batch) + '\n',
        directory + '/sysctl.conf': 'net.ipv4.ip_forward=0\nnet.ipv6.conf.all.forwarding=0\n',
        directory + '/forward.nft': (
            'table inet lanrith_vpp_service {\n'
            'chain forward { type filter hook forward priority filter; policy drop; }\n}\n'
        ),
        'usr/share/lanrith/vpp-service-plane.json': json.dumps(plane, sort_keys=True) + '\n',
    }
