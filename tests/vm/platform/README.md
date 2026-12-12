# Testing an accepted router boot

The standard TPM qualification in `vm.py` builds deployment 10 once. It checks manual staging from 9, interruption and failed health on the next trial, then uses the operator interface to stage the same signed 10 from 7 on an independent disk, firmware store and TPM. The latter guest must retain its SSH identity, recorded state, journal and populated DHCP leases across two boots. The qualification record includes the common manifest digest. Use a runner with enough space for both disposable disks and the factory and update workspaces.

## Private lab profile

Use an isolated network with no bridge to the physical network. Start an NTP peer on the simulated WAN and supply its numeric address. Keep both keys and derived files in a private location outside the repository. From the Lanrith source root, run the following command once for a series of tests.

```sh
python3 -m tests.vm.platform.lab_profile /private/owner/config.yaml /private/lab \
  --reservation core --ntp 198.51.100.123
```

The input must have a single reserved, disabled VPP port matching its inline hardware facts. The generator removes that reservation and facts from the copy. It checks that only hardware ownership disappears from the health plan, and that DHCP, firewall and policy rendering stay identical. The lab has a new machine and image ID, disposable signing and PCR authorities, a new operator SSH key and synthetic service credentials. The credential filenames correspond to the environment references in the generated YAML. Inject their exact bytes only into a private test build. The test certificates last one day. Use the same fixture for both slots.

The profile prepares inputs. It leaves installation, local peers, serial login hash, passphrases and the VM network under the lab operator's control. The original addresses and peer names remain in the private copy. Provide local peers and trust for the directory, routing and telemetry before attempting those acceptance checks. Keep production credentials and physical hardware out of the exercise.

## Readiness and lease checks

Run the following from the host after SSH becomes available, changing the expected deployment number as appropriate. The lab operator must be able to run the health check and read the firmware default via sudo. The standard VM fixture uses its dedicated SSH agent.

```sh
ssh lab-router python3 -I - 10 < tests/vm/platform/readiness.py
```

The command checks the boot ID, operator acceptance, persistent EFI selector, every unit in the running image's health plan, and a refreshed native result no more than 60 seconds old. Review failed optional units separately. Repeat after a clean reboot.

For a packaged Kea test, attach a dedicated unconfigured Ethernet peer named `peer<ID>` for each subnet ID in the generated configuration. Use only isolated links. Run as root inside that disposable client namespace. The test expects simple dynamic ranges and the generated router and DNS options.

```sh
umask 077
python3 tests/native/dhcp/lease_exchange.py /private/kea.json /private/leases.json
# Restart the packaged daemon with the same lease database and interfaces.
python3 tests/native/dhcp/lease_exchange.py /private/kea.json /private/leases.json --renew
```

This verifies Ethernet-level DHCP, including offer, acknowledgement and renewal. It does not establish VLAN tagging, RADIUS assignment, policy enforcement or forwarding across the guest. Check those independently with tagged clients and controlled receivers.
