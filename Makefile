.PHONY: build test test-go test-py bench wheel docker help

PYTHON ?= python3
GO ?= go

help:
	@echo "Targets: build | test | test-go | test-py | bench | wheel | docker"

build:
	bash scripts/build.sh

test-go:
	cd go-core && $(GO) vet ./... && $(GO) test ./... -count=1

test-py:
	PYTHONPATH=python/src PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest discover -s python/tests -p "test_*.py" -v

test: test-go test-py

bench:
	PYTHONPATH=python/src $(PYTHON) -m morphoob.benchmark

wheel:
	$(PYTHON) -m pip wheel . --no-deps -w dist

docker:
	docker build -t morphoob:local .
