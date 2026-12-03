# Contributing

Open a focused change with its behavior, security impact and relevant evidence.
Use synthetic examples. Never submit a real deployment's topology, keys,
policies, inventories, logs or state.

Run the unit and native checks described in the README. Boot, storage, signing,
update and policy changes also need the affected qualification gates. Preserve
third-party licenses and source/patch attribution. Changes to dependencies,
workflows, exceptions or trust rules require review; automation proposes these
changes and does not approve them.

## Python development

Use Python 3.11 or newer. From the repository root, install the pinned application and development dependencies in a virtual environment.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r requirements.txt -r requirements-dev.txt
make format-python
make check-python
```

Use `make -k check-python` to see the results of all four checks in one run. The individual targets are `format-python-check`, `lint-python`, `check-python-imports`, and `test-python`. Ruff checks Python scripts with and without a filename extension, including mkosi hooks.

## Working on DNS

Start in `lanrith/compiler/dns/resolver.py` for Unbound configuration or `authoritative.py` in the same directory for BIND. The renderer returns the file contents the build will stage. DNS observation accounts and permissions belong in `lanrith/build/dns/install.py`. Zone seeding, migration, and observation collection execute on the router from `lanrith/runtime/dns`. When a change introduces a device module, add it to the appropriate inventory in `lanrith/build/runtime_files.py`.

Run the compiler and observation tests from the repository root.

```sh
python -m unittest discover -s tests/unit/compiler/dns -t . -v
python -m unittest discover -s tests/unit/runtime/dns -t . -v
```

Native daemon tests live in `tests/native/dns`. The synthetic qualification report used by unit tests lives in `tests/support/dns/dns_fixture.py`. The DNS qualification command takes an admitted base archive and its builder image. Run it on a disposable Linux runner with the container and systemd privileges used by the build workflow.

```sh
python scripts/qualify/dns/qualify_dns.py --builder "$BUILDER" --base "$BASE" --result "$RESULT"
```

When a qualification depends on another source file, include that file in the evidence inventory in `lanrith/build/qualification/dns_qualification.py` and exercise the digest check. The release process needs fresh evidence for the moved sources.
