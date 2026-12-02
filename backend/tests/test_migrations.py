from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_initial_migration_upgrades_and_downgrades(tmp_path, monkeypatch):
    monkeypatch.delenv('DATABASE_URL', raising=False)
    database_path = tmp_path / 'migration-test.db'
    config_path = Path(__file__).resolve().parents[1] / 'alembic.ini'
    config = Config(str(config_path))
    config.set_main_option('sqlalchemy.url', f'sqlite:///{database_path.as_posix()}')

    command.upgrade(config, 'head')
    engine = create_engine(f'sqlite:///{database_path.as_posix()}')
    inspector = inspect(engine)
    assert {
        'sensors', 'flows', 'alerts', 'cases', 'case_alerts', 'reviewed_labels',
        'audit_events', 'simulation_runs', 'model_versions', 'alembic_version',
        'decision_snapshots',
    } <= set(inspector.get_table_names())
    assert 'uq_alert_evidence' in {item['name'] for item in inspector.get_unique_constraints('alerts')}
    assert 'ck_flows_src_port' in {item['name'] for item in inspector.get_check_constraints('flows')}
    assert 'ck_decision_snapshots_contract' in {
        item['name'] for item in inspector.get_check_constraints('decision_snapshots')
    }
    engine.dispose()

    command.downgrade(config, 'base')
    engine = create_engine(f'sqlite:///{database_path.as_posix()}')
    assert set(inspect(engine).get_table_names()) == {'alembic_version'}
    engine.dispose()
