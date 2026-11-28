.PHONY: install dev lint format test cov serve docker

install:
	pip install .

dev:
	pip install -e ".[dev]"

lint:
	ruff check src tests
	ruff format --check src tests

format:
	ruff format src tests
	ruff check --fix src tests

test:
	pytest

cov:
	pytest --cov=osintdeck --cov-report=term-missing

serve:
	osintdeck serve --reload

docker:
	docker compose up --build
