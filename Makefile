PYTHON ?= python3
VENV ?= .venv
VENV_PYTHON := $(VENV)/bin/python

.DEFAULT_GOAL := help
.DELETE_ON_ERROR:
.PHONY: help venv install test lint run

help:
	@printf '%s\n' \
		'make venv     Create the virtual environment' \
		'make install  Install LogBridge and its development tools' \
		'make test     Run the test suite' \
		'make lint     Check lint and formatting with Ruff' \
		'make run      Run the LogBridge CLI'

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
