.PHONY: up down demo demo-wait test policy-test security-tests lint audit secrets media clean

up:              ## start the whole stack (gateway + dashboard http://localhost:8700)
	docker compose up -d --build --wait

down:
	docker compose down

demo:            ## run the multi-agent demo (scripted, deliberately gullible planner)
	docker compose --profile demo run --rm agents

demo-wait:       ## same, but held calls wait up to 2 minutes for an approval in the dashboard
	docker compose --profile demo run --rm agents --wait-for-approval 120

test:            ## unit + integration tests against a real PostgreSQL (platform_test database)
	docker compose --profile test run --rm --build tests pytest --cov

policy-test:     ## Rego unit tests and formatting
	docker run --rm -v "$(PWD)/policies:/p:ro" -w /p openpolicyagent/opa@sha256:122d5f681998773f0d25825dcb27d42e33f3324c0944206f44b5e6c6be3d4ef9 test . -v
	docker run --rm -v "$(PWD)/policies:/p:ro" -w /p openpolicyagent/opa@sha256:122d5f681998773f0d25825dcb27d42e33f3324c0944206f44b5e6c6be3d4ef9 fmt --list --fail .

security-tests:  ## the attack suite against the running stack; writes reports/security-report.md
	mkdir -p reports && chmod a+rwx reports
	docker compose --profile test run --rm --build security-tests

lint:            ## ruff + mypy --strict
	docker compose --profile test build tests
	docker run --rm --user "$(shell id -u):$(shell id -g)" -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/c -e UV_CACHE_DIR=/tmp/uv --entrypoint sh -v "$(PWD):/app" -w /app smg:dev -c \
	  "ruff format --check . && ruff check . && mypy"

audit:           ## known-vulnerability scan of the locked runtime dependencies
	docker compose --profile test build tests
	docker run --rm --user "$(shell id -u):$(shell id -g)" -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/c -e UV_CACHE_DIR=/tmp/uv --entrypoint sh -v "$(PWD):/app" -w /app smg:dev -c \
	  "uv export --no-dev --no-emit-project --format requirements-txt > /tmp/r.txt && pip-audit --strict --require-hashes --disable-pip -r /tmp/r.txt"

secrets:         ## gitleaks over the whole git history
	docker run --rm -v "$(PWD):/repo" zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f git /repo --redact --verbose

media:           ## re-capture the screenshots, the demo GIF and the cover
	./scripts/capture_media.sh

clean:           ## remove containers AND volumes (database, Keycloak, keys, files)
	docker compose --profile test --profile demo down -v
