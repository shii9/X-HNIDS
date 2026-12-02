#!/usr/bin/env python3
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
required=['README.md','AGENTS.md','STATUS.md','docs/01_PRD.md','docs/02_TRD.md',
'docs/03_TOOLS_FLOW.md','docs/04_UI_UX_BRIEF.md',
'docs/05_BACKEND_ARCHITECTURE_DATABASE.md','docs/06_IMPLEMENTATION_PLAN.md',
'docs/architecture/01_system_overview.mmd','docs/architecture/02_offline_training.mmd',
'docs/architecture/03_live_detection.mmd','docs/research/FEATURE_PARITY_PROTOCOL.md',
'docs/architecture/04_level_by_level.mmd','plans/LEVEL_BY_LEVEL_IMPLEMENTATION.md',
'backend/app/main.py','backend/tests/test_api.py','frontend/src/App.tsx','database/schema.sql',
'models/registry/model_bundle.template.json','contracts/model_bundle.schema.json',
'contracts/decision_policy.schema.json']
missing=[r for r in required if not (ROOT/r).is_file()]
print(f'Structure: {len(required)-len(missing)}/{len(required)} required files present')
if missing: print('Missing:',missing);sys.exit(1)
