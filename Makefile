# Run from the repository root. Python source requires no compilation.
PYTHON ?= python3
ifeq ($(OS),Windows_NT)
VENV_PYTHON := .venv-analysis/Scripts/python.exe
else
VENV_PYTHON := .venv-analysis/bin/python
endif
ANALYSIS_PYTHON ?= $(if $(wildcard $(VENV_PYTHON)),$(VENV_PYTHON),$(PYTHON))
REF ?= HEAD
ORIGINAL_REF := e4deedce5c7ae7b0b3c984aac2ec4aeaca9c3dde

.PHONY: help all setup check test verify run reproduce
.DEFAULT_GOAL := help

help:
	@echo "make verify     Run offline tooling tests and validate saved results"
	@echo "make setup      Install the pinned Bandit and CodeQL tools (internet required)"
	@echo "make check      Check installed analyzer versions without downloading"
	@echo "make run        Scan committed HEAD and generate tables in a new results/runs/ folder"
	@echo "make reproduce  Rerun the original recorded experiment in a new results/runs/ folder"
	@echo "Overrides: PYTHON=python3 ANALYSIS_PYTHON=/path/to/python REF=commit"

all: verify

setup:
	"$(PYTHON)" setup_analyzers.py

check:
	"$(PYTHON)" setup_analyzers.py --check

test:
	"$(PYTHON)" -m unittest discover -s tests -v

verify: test

run:
	"$(ANALYSIS_PYTHON)" run_analyzers.py --ref "$(REF)"

reproduce:
	"$(ANALYSIS_PYTHON)" run_analyzers.py --ref "$(ORIGINAL_REF)"
