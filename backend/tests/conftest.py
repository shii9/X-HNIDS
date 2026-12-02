import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# In-memory test DB for CI, no external DB required.
os.environ['DATABASE_URL']='sqlite://'
os.environ['XHNIDS_ENV']='test'
os.environ['XHNIDS_COLLECTOR_ADMIN_TOKEN']='test-admin-token-0123456789abcdef'
os.environ['XHNIDS_COLLECTOR_KEY_PEPPER']='test-only-collector-pepper-0123456789'
os.environ.pop('MODEL_BUNDLE_MANIFEST', None)
os.environ.pop('DECISION_POLICY_MANIFEST', None)
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.db import Base, SessionLocal, engine

@pytest.fixture
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as c:
        yield c

@pytest.fixture
def db_session():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
