"""Hard boundary between normalized telemetry and trained models.

This module deliberately NEVER guesses benchmark features or predictions.
When a validated model bundle is present and all gates pass, it delegates
to the frozen inference runtime in model_runtime.py.
"""
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any

from .feature_integrity import feature_status
from .model_bundle import (
    APPROVED_STATES,
    GOLDEN_VALIDATED_STATES,
    ModelBundleValidationError,
    validate_model_bundle,
)

logger = logging.getLogger(__name__)


BRANCH_DEFINITIONS = (
    ('classical', 'Classical branch', ('decision_tree', 'isolation_forest')),
    ('ensemble', 'Ensemble branch', ('xgboost', 'random_forest', 'extra_trees')),
    ('neural', 'Neural branch', ('resmlp', 'tabnet')),
    ('fusion', 'Fusion and calibration', ('catboost',)),
)

UPLOADED_ARTIFACT_DIRECTORY = (
    Path(__file__).resolve().parents[3]
    / 'models' / 'artifacts' / 'Deployment_Bundle'
)


@lru_cache(maxsize=1)
def uploaded_model_inventory() -> dict[str, Any]:
    """Inspect supplied artifacts without importing or deserializing any model.

    The inventory is deliberately evidence-only: pickle, Keras, CatBoost, and
    XGBoost files are hashed as opaque bytes and are never loaded in the API
    process.  A separately approved manifest is still required for inference.
    """
    directory = UPLOADED_ARTIFACT_DIRECTORY
    if not directory.is_dir():
        return {
            'present': False,
            'directory': str(directory),
            'artifact_count': 0,
            'artifacts': [],
            'schema': None,
            'portable_artifact_count': 0,
            'unsafe_serialization_count': 0,
            'activation_requirements': [
                'Download a model package with a trusted model-bundle manifest and approved portable artifacts.',
            ],
            'safe_to_execute': False,
            'reason': 'No supplied model-artifact directory was found.',
        }

    artifacts = []
    for path in sorted(item for item in directory.rglob('*') if item.is_file()):
        digest = hashlib.sha256()
        with path.open('rb') as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b''):
                digest.update(block)
        artifacts.append({
            'path': str(path.relative_to(directory)).replace('\\', '/'),
            'extension': path.suffix.lower() or 'none',
            'size_bytes': path.stat().st_size,
            'sha256': digest.hexdigest(),
            'execution_status': 'not_loaded',
        })

    schema = None
    schema_path = directory / 'model_schema.json'
    if schema_path.is_file():
        try:
            raw_schema = json.loads(schema_path.read_text(encoding='utf-8'))
            selected = raw_schema.get('selected_features', [])
            processed = raw_schema.get('processed_feature_names', [])
            classes = raw_schema.get('class_names', [])
            schema = {
                'pipeline_version': raw_schema.get('pipeline_version'),
                'selected_feature_count': len(selected) if isinstance(selected, list) else 0,
                'processed_feature_count': len(processed) if isinstance(processed, list) else 0,
                'class_names': classes if isinstance(classes, list) else [],
                'calibrator': raw_schema.get('calibrator'),
            }
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            schema = {'parse_status': 'invalid'}

    extensions = {artifact['extension'] for artifact in artifacts}
    safe_portable_count = sum(
        artifact['extension'] in {'.onnx', '.json', '.ubj', '.cbm', '.safetensors', '.npz'}
        for artifact in artifacts
    )
    unsafe_serialization_count = sum(
        artifact['extension'] in {'.pkl', '.pickle', '.joblib', '.dill'}
        for artifact in artifacts
    )
    activation_requirements = [
        'Map eight required branch artifacts to approved portable formats in a signed model-bundle manifest.',
        'Provide the fitted preprocessing contract, categorical unknown handling, and all 13 engineered feature definitions.',
        'Provide at least 10 golden vectors and validated calibration evidence from the training environment.',
        'Record a human approval identity before enabling shadow or active scoring.',
    ]
    if unsafe_serialization_count:
        activation_requirements.insert(
            1,
            f'{unsafe_serialization_count} supplied pickle artifacts are intentionally not deserialized by the API; export trusted portable replacements.',
        )
    return {
        'present': True,
        'directory': str(directory),
        'artifact_count': len(artifacts),
        'artifacts': artifacts,
        'schema': schema,
        'portable_artifact_count': safe_portable_count,
        'unsafe_serialization_count': unsafe_serialization_count,
        'activation_requirements': activation_requirements,
        'safe_to_execute': False,
        'reason': (
            'Artifacts are inventoried and hashed only. They remain untrusted until a signed '
            'bundle manifest, preprocessing contract, golden vectors, calibration, and approval are supplied.'
        ),
    }

@dataclass(frozen=True)
class InferenceUnavailable:
    status: str = 'model_not_configured'
    reason: str = 'No approved trained bundle and verified feature parity contract are installed.'
    bundle_id: str | None = None


@dataclass(frozen=True)
class InferenceReady:
    status: str = 'serving'
    reason: str = 'Frozen inference runtime is loaded and serving predictions.'
    bundle_id: str | None = None
    bundle_root: Path | None = None
    manifest: dict[str, Any] | None = None


def inference_availability() -> InferenceUnavailable | InferenceReady:
    """Return a truthful readiness state without loading executable artifacts."""
    manifest_path = os.getenv('MODEL_BUNDLE_MANIFEST')
    if not manifest_path:
        return InferenceUnavailable()
    try:
        bundle = validate_model_bundle(manifest_path)
    except ModelBundleValidationError as exc:
        return InferenceUnavailable(status='model_bundle_invalid', reason=str(exc))
    bundle_id = str(bundle.manifest['bundle_id'])
    if bundle.deployment_status != 'active':
        return InferenceUnavailable(
            status='model_not_active',
            reason=f'Model bundle lifecycle state is {bundle.deployment_status!r}, not active.',
            bundle_id=bundle_id,
        )

    # All gates passed — runtime can be initialized
    return InferenceReady(
        bundle_id=bundle_id,
        bundle_root=bundle.bundle_root,
        manifest=bundle.manifest,
    )


def model_readiness() -> dict[str, Any]:
    """Describe the Level 4 artifact and safety gates without loading models."""
    availability = inference_availability()
    manifest_path = os.getenv('MODEL_BUNDLE_MANIFEST')
    benchmark = next(
        contract
        for contract in feature_status()['contracts']
        if contract['contract_id'] == 'benchmark_compat'
    )
    is_serving = isinstance(availability, InferenceReady)
    base = {
        'level': 4,
        'status': availability.status,
        'reason': availability.reason,
        'serving_enabled': is_serving,
        'bundle_id': availability.bundle_id,
        'lifecycle_status': 'missing',
        'artifact_count': 0,
        'required_artifact_count': 8,
        'uploaded_inventory': uploaded_model_inventory(),
        'branches': [
            {
                'branch_id': branch_id,
                'title': title,
                'models': list(models),
                'status': 'missing',
                'formats': {},
            }
            for branch_id, title, models in BRANCH_DEFINITIONS
        ],
        'gates': {
            'artifact_hashes_valid': False,
            'benchmark_feature_parity': bool(
                benchmark['status'] == 'ready' and benchmark['model_compatible']
            ),
            'golden_vectors_validated': False,
            'calibration_validated': False,
            'human_approved': False,
            'runtime_implemented': is_serving,
        },
    }
    if not manifest_path:
        return base
    try:
        bundle = validate_model_bundle(manifest_path)
    except ModelBundleValidationError:
        return base

    manifest = bundle.manifest
    lifecycle = bundle.deployment_status
    branch_inventory = []
    for branch_id, title, model_names in BRANCH_DEFINITIONS:
        branch_inventory.append({
            'branch_id': branch_id,
            'title': title,
            'models': list(model_names),
            'status': 'hash_verified',
            'formats': {
                name: manifest['models'][name]['format'] for name in model_names
            },
        })
    return {
        **base,
        'lifecycle_status': lifecycle,
        'artifact_count': len(bundle.artifacts),
        'branches': branch_inventory,
        'gates': {
            **base['gates'],
            'artifact_hashes_valid': True,
            'golden_vectors_validated': lifecycle in GOLDEN_VALIDATED_STATES,
            'calibration_validated': manifest['calibration']['status'] == 'validated',
            'human_approved': lifecycle in APPROVED_STATES and lifecycle != 'retired',
        },
    }


def predict_normalized_flow(flow: dict) -> InferenceUnavailable | dict[str, Any]:
    """Run frozen inference on a normalized flow dict.

    Returns InferenceUnavailable if the runtime is not ready,
    or a prediction result dict with calibrated probabilities.
    """
    availability = inference_availability()
    if isinstance(availability, InferenceUnavailable):
        return availability

    # Import and run the frozen runtime
    from .model_runtime import get_runtime, predict_flow

    rt = get_runtime(availability.bundle_root, availability.manifest)
    if not rt.loaded:
        return InferenceUnavailable(
            status='runtime_load_failed',
            reason=rt.load_error or 'Model runtime failed to initialize.',
            bundle_id=availability.bundle_id,
        )

    try:
        result = predict_flow(rt, flow)
        result['bundle_id'] = availability.bundle_id
        result['model_version'] = availability.manifest.get('version', 'unknown')
        return result
    except Exception as exc:
        logger.error("Inference error: %s", exc, exc_info=True)
        return InferenceUnavailable(
            status='inference_error',
            reason=f'Inference failed: {exc}',
            bundle_id=availability.bundle_id,
        )
