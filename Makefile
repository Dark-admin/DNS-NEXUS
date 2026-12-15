# Comprobaciones locales sin sudo. La CI también valida el ZIP y la instalación.
SHELL := /bin/bash
PYTHON ?= python3
SHELLCHECK ?= shellcheck

.PHONY: help check check-bash check-shellcheck check-python test banner clean

help: ## Muestra esta ayuda
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'

check: check-bash check-shellcheck check-python ## Sintaxis, ShellCheck y suite local con un intérprete

check-bash: ## Sintaxis de los scripts Bash
	bash -n nexo-dns.sh
	bash -n tests/test_firewall_namespace.sh

check-shellcheck: ## ShellCheck con el umbral de la CI
	$(SHELLCHECK) -S warning nexo-dns.sh tests/test_firewall_namespace.sh

check-python: ## Compilación y pruebas de Python
	$(PYTHON) -m compileall -q dashboard.py tests tools
	$(PYTHON) -m unittest discover -s tests -v

test: check-python ## Alias de las pruebas Python

banner: ## Previsualiza la portada de los dos motores sin root
	NO_COLOR=1 TERM=xterm NEXO_ENGINE=pihole NEXO_LOGO=mini bash nexo-dns.sh banner
	NO_COLOR=1 TERM=xterm NEXO_ENGINE=adguard NEXO_LOGO=mini bash nexo-dns.sh banner

clean: ## Borra los artefactos locales de Python
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
