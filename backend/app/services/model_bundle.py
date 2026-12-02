"""Fail-closed validation for immutable, user-supplied model bundles.

This module verifies metadata and file hashes only. It deliberately does not
deserialize or execute any model artifact.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator


MAX_MANIFEST_BYTES = 1_000_000
UNSAFE_ARTIFACT_SUFFIXES = {'.pkl', '.pickle', '.dill'}
APPROVED_STATES = {'approved', 'shadow', 'active', 'retired'}
GOLDEN_VALIDATED_STATES = {'golden_validated', *APPROVED_STATES}


class ModelBundleValidationError(ValueError):
    """Raised when a bundle cannot cross the validation boundary."""


@dataclass(frozen=True)
class ValidatedModelBundle:
    manifest_path: Path
    bundle_root: Path
    manifest: dict[str, Any]
    artifacts: dict[str, Path]

    @property
    def deployment_status(self) -> str:
        return str(self.manifest['approval']['status'])


def _default_schema_path() -> Path:
    return Path(__file__).resolve().parents[3] / 'contracts' / 'model_bundle.schema.json'


def _load_json(path: Path, *, size_limit: int | None = None) -> dict[str, Any]:
    if not path.is_file():
        raise ModelBundleValidationError(f'JSON file does not exist: {path}')
    if size_limit is not None and path.stat().st_size > size_limit:
        raise ModelBundleValidationError(f'JSON file exceeds {size_limit} bytes: {path}')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ModelBundleValidationError(f'Invalid UTF-8 JSON in {path.name}: {exc}') from exc
    if not isinstance(value, dict):
        raise ModelBundleValidationError(f'{path.name} must contain a JSON object')
    return value


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_artifact(bundle_root: Path, relative_path: str) -> Path:
    supplied = Path(relative_path)
    if supplied.is_absolute() or '..' in supplied.parts:
        raise ModelBundleValidationError(f'Artifact path must stay inside the bundle: {relative_path}')
    resolved = (bundle_root / supplied).resolve(strict=False)
    try:
        resolved.relative_to(bundle_root)
    except ValueError as exc:
        raise ModelBundleValidationError(f'Artifact path escapes the bundle: {relative_path}') from exc
    if resolved.suffix.lower() in UNSAFE_ARTIFACT_SUFFIXES:
        raise ModelBundleValidationError(f'Unsafe executable serialization is forbidden: {relative_path}')
    if not resolved.is_file():
        raise ModelBundleValidationError(f'Artifact does not exist: {relative_path}')
    return resolved


@lru_cache(maxsize=16)
def _cached_validate_model_bundle(
    manifest_str: str,
    schema_str: str | None,
    manifest_mtime: float,
) -> ValidatedModelBundle:
    manifest_file = Path(manifest_str)
    manifest = _load_json(manifest_file, size_limit=MAX_MANIFEST_BYTES)
    schema = _load_json(Path(schema_str).resolve() if schema_str else _default_schema_path())

    errors = sorted(Draft202012Validator(schema).iter_errors(manifest), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        location = '.'.join(str(part) for part in first.absolute_path) or '<root>'
        raise ModelBundleValidationError(f'Manifest schema error at {location}: {first.message}')

    approval = manifest['approval']
    status = approval['status']
    if status in APPROVED_STATES and not approval['approved_by']:
        raise ModelBundleValidationError(f'approval.approved_by is required for status {status}')
    if status in GOLDEN_VALIDATED_STATES and len(manifest['golden_vectors']) < 10:
        raise ModelBundleValidationError(f'At least 10 golden vectors are required for status {status}')
    if status in GOLDEN_VALIDATED_STATES and manifest['calibration']['status'] != 'validated':
        raise ModelBundleValidationError(f'Validated calibration is required for status {status}')

    for index, vector in enumerate(manifest['golden_vectors']):
        probability_sum = sum(vector['expected_probabilities'])
        if abs(probability_sum - 1.0) > 1e-6:
            raise ModelBundleValidationError(
                f'golden_vectors[{index}] probabilities must sum to 1 (got {probability_sum})'
            )

    bundle_root = manifest_file.parent.resolve()
    artifacts: dict[str, Path] = {}
    seen_paths: set[Path] = set()
    for model_name, artifact in manifest['models'].items():
        resolved = _resolve_artifact(bundle_root, artifact['path'])
        if resolved in seen_paths:
            raise ModelBundleValidationError(f'Artifact path is reused by multiple models: {artifact["path"]}')
        seen_paths.add(resolved)
        actual_hash = _sha256(resolved)
        if actual_hash != artifact['sha256']:
            raise ModelBundleValidationError(
                f'Checksum mismatch for {model_name}: expected {artifact["sha256"]}, got {actual_hash}'
            )
        artifacts[model_name] = resolved

    return ValidatedModelBundle(
        manifest_path=manifest_file,
        bundle_root=bundle_root,
        manifest=manifest,
        artifacts=artifacts,
    )


def validate_model_bundle(
    manifest_path: str | Path,
    *,
    schema_path: str | Path | None = None,
) -> ValidatedModelBundle:
    """Validate schema, lifecycle rules, artifact confinement, and SHA-256 sums."""
    manifest_file = Path(manifest_path).resolve(strict=False)
    mtime = manifest_file.stat().st_mtime if manifest_file.is_file() else 0.0
    schema_str = str(Path(schema_path).resolve()) if schema_path else None
    return _cached_validate_model_bundle(str(manifest_file), schema_str, mtime)
