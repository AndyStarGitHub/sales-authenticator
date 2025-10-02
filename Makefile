.PHONY: setup up down logs test fmt lint migrate


setup:
    python -m pip install --upgrade pip
    pip install poetry
    poetry install


up:
    docker compose up -d --build
    docker compose logs -f app


down:
    docker compose down -v


logs:
    docker compose logs -f --tail 200 app


test:
    docker compose run --rm tests


migrate:
    alembic upgrade head


fmt:
    ruff check --select I --fix .
    ruff format .


lint:
    ruff check .
