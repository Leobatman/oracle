.PHONY: install test lint fmt demo api up down

install:
	pip install -e ".[dev]"

test:
	pytest --cov=oracle --cov-report=term-missing

lint:
	ruff check src tests
	ruff format --check src tests
	mypy src

fmt:
	ruff format src tests
	ruff check --fix src tests

demo:
	oracle analyze \
		--nmap samples/lab-nmap.xml \
		--nuclei samples/lab-nuclei.jsonl \
		--context samples/lab-context.json \
		--offline-intel samples/lab-intel.json

api:
	uvicorn oracle.api.main:app --reload --host 127.0.0.1 --port 8000

up:
	docker compose up -d --build

down:
	docker compose down
