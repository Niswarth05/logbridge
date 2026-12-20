PYTHON ?= python3
VENV ?= .venv
VENV_PYTHON := $(VENV)/bin/python
DB ?= events.sqlite3
PORT ?= 8000
SYSLOG_HOST ?= 127.0.0.1
SYSLOG_PORT ?= 1514
SYSLOG_TRANSPORT ?= udp
COLLECT_PARSER ?= auto
REAL_DATA ?= dist/real-data
REAL_REPORT ?= dist/stage7a.json

.DEFAULT_GOAL := help
.DELETE_ON_ERROR:
.PHONY: help venv install test lint run serve collect demo benchmark-real

help:
	@printf '%s\n' \
		'make venv     Create the virtual environment' \
		'make install  Install LogBridge and its development tools' \
		'make test     Run the test suite' \
		'make benchmark-real  Evaluate verified local sources (REAL_DATA=..., REAL_REPORT=...)' \
		'make benchmark-performance[-quick]  Run isolated workloads (PERF_ARGS=...)' \
		'make lint     Check lint and formatting with Ruff' \
		'make run      Run the LogBridge CLI' \
		'make demo     Start a fresh synthetic dashboard (requires the api extra)' \
		'make serve    Start the local API (DB=events.sqlite3 PORT=8000)' \
		'make collect  Receive Syslog (SYSLOG_TRANSPORT=udp or tcp, SYSLOG_PORT=1514)'

venv: $(VENV_PYTHON)

$(VENV_PYTHON):
	"$(PYTHON)" -m venv "$(VENV)"

install: venv
	"$(VENV_PYTHON)" -m pip install -r requirements.txt

test: venv
	"$(VENV_PYTHON)" -m pytest

lint: venv
	"$(VENV_PYTHON)" -m ruff check .
	"$(VENV_PYTHON)" -m ruff format --check .

run: venv
	"$(VENV_PYTHON)" -m logbridge $(ARGS)

demo: venv
	"$(VENV_PYTHON)" scripts/demo.py --port "$(PORT)"

serve: venv
	"$(VENV_PYTHON)" -m logbridge serve --db "$(DB)" --port "$(PORT)"

collect: venv
	"$(VENV_PYTHON)" -m logbridge collect --transport "$(SYSLOG_TRANSPORT)" --host "$(SYSLOG_HOST)" \
		--port "$(SYSLOG_PORT)" --parser "$(COLLECT_PARSER)" --db "$(DB)"

benchmark-real:
	"$(VENV_PYTHON)" -m benchmarks.real --data "$(REAL_DATA)" --output "$(REAL_REPORT)"

.PHONY: benchmark-performance benchmark-performance-quick
benchmark-performance benchmark-performance-quick: venv
	"$(VENV_PYTHON)" -m benchmarks.performance $(if $(filter %-quick,$@),--quick) $(PERF_ARGS)
