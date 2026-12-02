.PHONY: test migrate downgrade api frontend demo

test:
	python -m pytest backend/tests -q
migrate:
	python -m alembic -c backend/alembic.ini upgrade head
downgrade:
	python -m alembic -c backend/alembic.ini downgrade -1
api:
	uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8001
frontend:
	cd frontend && npm run dev

demo:
	python scripts/seed_demo.py
