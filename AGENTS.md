# Repository instructions

## Python layout

Place configuration parsing, validation, and rendering in `lanrith/compiler`. Place image assembly, signing, and build admission in `lanrith/build`. Choose a service directory within the layer. Device code belongs in `lanrith/runtime` and can import runtime modules, shared contracts, and the standard library. Put a representation in `lanrith/contracts` when build and device code both use it. Keep test fixtures and qualification probes in `tests`.

## Readability

- Use a blank line between distinct steps in a function. Keep a lookup with its validation, resource acquisition with its cleanup setup, and related declarations together.
- Separate setup, action, and assertions in tests when those phases exist. Group assertions about the same result.
- Wrap calls and literals at meaningful boundaries. Review the formatted diff for clarity, especially where data becomes a generated unit, shell fragment, or configuration file.
- Preserve the interpreter, installed path, and output of device commands when moving their implementation. Update the image inventory, qualification source lists, and their independent checks together.

## Checks

Use the pinned Ruff in `requirements-dev.txt` and the settings in `pyproject.toml`. Run `make format-python` after editing Python and `make check-python` before submitting. Fix findings in the code. Additional exceptions require review of the rule, its scope, and the reason. Keep authored programs in the checked file set and keep suppressions and violation baselines out of the source tree.

The repository license covers authored Python files. The approved Ruff policy omits `CPY001`, which would require a separate copyright notice in each file.
