PYTHON ?= python3
RUFF ?= ruff
export RUFF

.PHONY: format-python format-python-check lint-python check-python test-python check-python-imports

format-python:
	$(PYTHON) scripts/checks/python.py format

format-python-check:
	$(PYTHON) scripts/checks/python.py format-check

lint-python:
	$(PYTHON) scripts/checks/python.py lint

test-python:
	$(PYTHON) -m unittest discover -s tests/unit -t . -v

check-python-imports:
	$(PYTHON) scripts/checks/imports.py

check-python: format-python-check lint-python check-python-imports test-python
