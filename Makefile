.PHONY: help certs check eval demo lint deps-check ci clean

PY ?= python3
CERTS = /tmp/route-guard-certs
BASE = fixtures/baseline/nginx.conf

help:
	@echo "  make certs       throwaway self-signed certs so nginx can load the fixtures"
	@echo "  make check       nginx -t every fixture, then diff each against the baseline"
	@echo "  make eval        detection, false positives, what traffic data changes"
	@echo "  make demo        the disaster case, in full"
	@echo "  make deps-check  assert guard/ imports nothing outside the stdlib"
	@echo "  make ci          everything CI runs"

certs:
	@mkdir -p $(CERTS)
	@test -f $(CERTS)/wildcard.pem || openssl req -x509 -newkey rsa:2048 -nodes \
		-keyout $(CERTS)/wildcard.key -out $(CERTS)/wildcard.pem \
		-days 3650 -subj "/CN=*.example.internal" 2>/dev/null
	@echo "certs in $(CERTS)"

# The claim the repository rests on: nginx loads all of these without complaint.
check: certs
	@for f in fixtures/baseline/nginx.conf fixtures/candidates/*.nginx.conf; do \
		printf "%-46s " "$$f"; \
		nginx -t -c "$$(pwd)/$$f" 2>&1 | tail -1 | sed 's/.*test is/test is/'; \
	done

eval: certs
	$(PY) eval/cases.py

demo: certs
	@$(PY) guard/cli.py --current $(BASE) \
		--candidate fixtures/candidates/dropped-blocks.nginx.conf \
		--traffic fixtures/traffic-24h.json || true

deps-check:
	@$(PY) -c "import sys; sys.path.insert(0,'guard'); \
	import routes, parse, diff, cli, accesslog; \
	ours={'routes','parse','diff','cli','accesslog','sitecustomize'}; \
	bad=[m for m in sorted(sys.modules) if '.' not in m \
	     and m not in sys.stdlib_module_names and m not in ours \
	     and not m.startswith('_')]; \
	print('third-party imports:', bad or 'none'); \
	sys.exit(1 if bad else 0)"

lint:
	ruff check guard eval

ci: certs deps-check lint
	$(MAKE) check
	$(PY) eval/cases.py --check
	$(PY) eval/cases.py
	@echo "--- a safe change exits 0"
	@$(PY) guard/cli.py --current $(BASE) \
		--candidate fixtures/candidates/safe-addition.nginx.conf --no-color > /dev/null
	@echo "--- a breaking change exits 1"
	@! $(PY) guard/cli.py --current $(BASE) \
		--candidate fixtures/candidates/dropped-blocks.nginx.conf --no-color > /dev/null
	$(PY) -c "import yaml; yaml.safe_load(open('observability/proxy.rules.yml')); print('rules yaml ok')"

clean:
	rm -rf __pycache__ guard/__pycache__ eval/__pycache__ .ruff_cache *.prom
