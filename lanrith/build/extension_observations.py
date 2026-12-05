"""Install the observation endpoints selected by admitted extensions."""

from pathlib import Path

from lanrith.build.dns import install as dns_observations
from lanrith.build.firewall import install as firewall_observations
from lanrith.compiler.extensions.extension_observations import resolve
from lanrith.compiler.logs import logs
from lanrith.compiler.policy import policy_agent
from lanrith.contracts.release.release import require


def install(
    configuration: dict,
    declarations: list[list[dict]],
    destination: Path,
    *,
    access_backend: str = 'tun',
) -> None:
    """Install the observation permissions selected by the extension declarations."""
    observer = resolve(configuration, declarations)
    log_observer = resolve(configuration, declarations, service='logs')
    dns_observer = resolve(configuration, declarations, service='dns')
    firewall_observer = resolve(configuration, declarations, service='firewall')
    # Core-owned generation is the only writer of this wiring. Extensions may
    # select a reader, but cannot supply a helper unit, command, path or parser.
    if observer is not None:
        files = policy_agent.render(configuration, observer=observer, access_backend=access_backend)
        for name in (
            'etc/router-policy-agent/runtime/runtime.json',
            'usr/lib/systemd/system/lanrith-policy-helper.service',
        ):
            path = destination / name
            require(
                path.is_file() and not path.is_symlink(), 'Core policy runtime wiring is missing.'
            )
            path.write_text(files[name])
        socket = 'usr/lib/systemd/system/lanrith-policy-helper-observations.socket'
        with (destination / socket).open('x') as stream:
            stream.write(files[socket])
    if dns_observer is not None:
        dns_observations.install(configuration, dns_observer, destination)
    if firewall_observer is not None:
        firewall_observations.install(firewall_observer, destination)
    if log_observer is not None:
        files = logs.render(configuration, observer=log_observer)
        for name in (
            'usr/share/lanrith/logs.json',
            'etc/alloy/config.alloy',
            'etc/systemd/system/alloy.service.d/60-lanrith.conf',
        ):
            path = destination / name
            require(
                not path.is_symlink()
                and (
                    path.is_file() or (not path.exists() and name == 'usr/share/lanrith/logs.json')
                ),
                'Core log runtime wiring is missing.',
            )
            path.write_text(files[name])
        for name in (
            'usr/lib/systemd/system/lanrith-log-health.service',
            'usr/lib/systemd/system/lanrith-log-restart.service',
            'usr/lib/tmpfiles.d/79-lanrith-log-observations.conf',
        ):
            path = destination / name
            require(not path.is_symlink(), 'Unexpected observation unit symlink.')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(files[name])
