"""Stage the native network files in disposable service-namespace fixtures."""

from pathlib import Path

from lanrith.compiler.network.attachments import link_mac
from lanrith.compiler.network.service_plane import network_commands, veth_files
from lanrith.runtime.network.service_runtime import run


def stage_network_commands(plane: dict) -> None:
    """Install the same iproute2 inputs the compiler writes into the private image."""
    files = {**network_commands(plane), **veth_files(plane['host_link'], plane['service_link'])}
    for relative, text in files.items():
        target = Path('/') / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    if Path('/proc/1/comm').read_text().strip() == 'systemd' and Path('/proc/self/ns/net').samefile(
        '/proc/1/ns/net'
    ):
        run(['systemctl', 'start', 'systemd-networkd.service'])
    else:
        # Packet fixtures boot a Python init or run in an isolated network namespace.
        host, peer = plane['host_link'], plane['service_link']
        run(
            [
                'ip',
                'link',
                'add',
                host,
                'address',
                link_mac(host),
                'type',
                'veth',
                'peer',
                'name',
                peer,
                'address',
                link_mac(peer),
            ],
        )
