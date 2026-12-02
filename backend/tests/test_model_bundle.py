import copy
import hashlib
import json

import pytest

from app.services.model_bundle import ModelBundleValidationError, validate_model_bundle
from app.services.model_adapter import model_readiness


MODEL_NAMES = (
    'decision_tree', 'isolation_forest', 'xgboost', 'random_forest',
    'extra_trees', 'resmlp', 'tabnet', 'catboost',
)


def build_bundle(tmp_path):
    models = {}
    for name in MODEL_NAMES:
        artifact = tmp_path / f'{name}.json'
        artifact.write_text(json.dumps({'model': name}), encoding='utf-8')
        models[name] = {
            'path': artifact.name,
            'sha256': hashlib.sha256(artifact.read_bytes()).hexdigest(),
            'format': 'json',
        }
    manifest = {
        'bundle_id': 'bundle-test-001',
        'version': '1.0.0',
        'training_dataset': 'UNSW-NB15-test-fixture',
        'contract_version': 'test-1',
        'preprocessing_hash': 'a' * 64,
        'class_order': ['Normal', 'Analysis', 'Backdoor', 'DoS', 'Exploits', 'Fuzzers', 'Generic', 'Reconnaissance', 'Shellcode', 'Worms'],
        'selected_features_ordered': ['duration'],
        'engineered_feature_definitions': [
            {'name': f'feature_{index}', 'formula': 'fixture_only', 'source_fields': ['duration']}
            for index in range(13)
        ],
        'meta_features_ordered': ['branch_1_score'],
        'models': models,
        'calibration': {'status': 'pending', 'method': 'not-yet-validated', 'reference': None},
        'approval': {'status': 'hash_verified', 'approved_by': None},
        'dependencies': {'python': '3.12'},
        'golden_vectors': [],
    }
    manifest_path = tmp_path / 'model_bundle.json'
    manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
    return manifest_path, manifest


def write_manifest(path, manifest):
    path.write_text(json.dumps(manifest), encoding='utf-8')


def test_valid_bundle_verifies_all_artifacts(tmp_path):
    manifest_path, _ = build_bundle(tmp_path)
    bundle = validate_model_bundle(manifest_path)
    assert bundle.deployment_status == 'hash_verified'
    assert set(bundle.artifacts) == set(MODEL_NAMES)


def test_bundle_rejects_checksum_mismatch(tmp_path):
    manifest_path, manifest = build_bundle(tmp_path)
    manifest['models']['catboost']['sha256'] = '0' * 64
    write_manifest(manifest_path, manifest)
    with pytest.raises(ModelBundleValidationError, match='Checksum mismatch for catboost'):
        validate_model_bundle(manifest_path)


def test_bundle_rejects_path_traversal(tmp_path):
    manifest_path, manifest = build_bundle(tmp_path)
    outside = tmp_path.parent / 'outside.json'
    outside.write_text('{}', encoding='utf-8')
    manifest['models']['catboost'].update(
        path='../outside.json', sha256=hashlib.sha256(outside.read_bytes()).hexdigest()
    )
    write_manifest(manifest_path, manifest)
    with pytest.raises(ModelBundleValidationError, match='must stay inside'):
        validate_model_bundle(manifest_path)


def test_bundle_rejects_unsafe_pickle_even_with_matching_hash(tmp_path):
    manifest_path, manifest = build_bundle(tmp_path)
    unsafe = tmp_path / 'catboost.pkl'
    unsafe.write_bytes(b'not actually a pickle')
    manifest['models']['catboost'].update(
        path=unsafe.name, sha256=hashlib.sha256(unsafe.read_bytes()).hexdigest()
    )
    write_manifest(manifest_path, manifest)
    with pytest.raises(ModelBundleValidationError, match='Unsafe executable serialization'):
        validate_model_bundle(manifest_path)


def test_active_bundle_requires_approval_and_golden_validation(tmp_path):
    manifest_path, manifest = build_bundle(tmp_path)
    active = copy.deepcopy(manifest)
    active['approval']['status'] = 'active'
    write_manifest(manifest_path, active)
    with pytest.raises(ModelBundleValidationError, match='approved_by'):
        validate_model_bundle(manifest_path)


def test_model_readiness_is_explicit_when_bundle_is_missing(monkeypatch):
    monkeypatch.delenv('MODEL_BUNDLE_MANIFEST', raising=False)
    readiness = model_readiness()
    assert readiness['level'] == 4
    assert readiness['status'] == 'model_not_configured'
    assert readiness['serving_enabled'] is False
    assert readiness['artifact_count'] == 0
    assert all(branch['status'] == 'missing' for branch in readiness['branches'])
    assert readiness['gates']['runtime_implemented'] is False
    inventory = readiness['uploaded_inventory']
    assert inventory['safe_to_execute'] is False
    assert inventory['activation_requirements']
    if inventory['present']:
        assert inventory['artifact_count'] >= 1
        assert inventory['portable_artifact_count'] >= 1
        assert inventory['unsafe_serialization_count'] >= 1


def test_model_readiness_reports_hash_verified_branch_inventory(tmp_path, monkeypatch):
    manifest_path, _ = build_bundle(tmp_path)
    monkeypatch.setenv('MODEL_BUNDLE_MANIFEST', str(manifest_path))
    readiness = model_readiness()
    assert readiness['status'] == 'model_not_active'
    assert readiness['bundle_id'] == 'bundle-test-001'
    assert readiness['lifecycle_status'] == 'hash_verified'
    assert readiness['artifact_count'] == 8
    assert all(branch['status'] == 'hash_verified' for branch in readiness['branches'])
    assert readiness['gates']['artifact_hashes_valid'] is True
    assert readiness['gates']['golden_vectors_validated'] is False


def test_model_status_api_is_fail_closed(client, monkeypatch):
    monkeypatch.delenv('MODEL_BUNDLE_MANIFEST', raising=False)
    response = client.get('/api/v1/models/status')
    assert response.status_code == 200
    body = response.json()
    assert body['status'] == 'model_not_configured'
    assert body['serving_enabled'] is False
