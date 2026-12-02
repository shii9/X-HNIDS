import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from dotenv import load_dotenv

# Load local environment variables (.env) in non-test mode
if os.getenv("XHNIDS_ENV") != "test":
    _env_path = Path(__file__).resolve().parents[2] / ".env"
    if _env_path.is_file():
        load_dotenv(_env_path)
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from .db import get_db, Sensor, Flow, Alert, Case, CaseAlert, ReviewedLabel, AuditEvent, utcnow
from .middleware import BodySizeLimitMiddleware, RequestIdMiddleware
from .schemas import FlowIn, CaseIn, CaseUpdate, LabelIn
from .services.model_adapter import inference_availability, predict_normalized_flow
from .services.source_routes import (
    MAX_PCAP_JSON_REQUEST_BYTES,
    MAX_PCAP_UPLOAD_BYTES,
    live_packet_sensor_status,
    router as source_router,
)
from .services.collector_routes import router as collector_router
from .services.feature_routes import router as feature_router
from .services.model_routes import router as model_router
from .services.decision_routes import router as decision_router
from .services.explanation_routes import router as explanation_router
from .services.pipeline_routes import router as pipeline_router
from .services.analyst_routes import router as analyst_router
from .services.platform_routes import router as platform_router
from .services.research_routes import router as research_router
from .services.recommendation_routes import router as recommendation_router
from .services.collector_auth import MAX_REQUEST_BYTES

app = FastAPI(title='X-HNIDS Starter API', version='0.1.0',
              description='Local-only starter; no trained model or live packet sensor bundled.')
origins = [o.strip() for o in os.getenv('CORS_ORIGINS', 'http://localhost:5173,http://127.0.0.1:5173,https://shii9.github.io').split(',') if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=['GET','POST','PATCH','DELETE','OPTIONS'],
                   allow_headers=['Content-Type','Authorization','X-Sensor-ID','X-Admin-Token','X-Request-ID'],
                   expose_headers=['X-Request-ID'])


@app.middleware('http')
async def private_network_access_middleware(request: Request, call_next):
    response = await call_next(request)
    if request.headers.get('access-control-request-private-network') == 'true':
        response.headers['Access-Control-Allow-Private-Network'] = 'true'
    return response
app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)
app.add_middleware(
    BodySizeLimitMiddleware,
    max_bytes=MAX_PCAP_JSON_REQUEST_BYTES,
    path_prefix="/api/v1/sources/pcap/upload",
)
app.add_middleware(
    BodySizeLimitMiddleware,
    max_bytes=MAX_PCAP_UPLOAD_BYTES,
    path_prefix="/api/v1/sources/pcap/upload-binary",
)
app.add_middleware(RequestIdMiddleware)
app.include_router(source_router)
app.include_router(collector_router)
app.include_router(feature_router)
app.include_router(model_router)
app.include_router(decision_router)
app.include_router(explanation_router)
app.include_router(pipeline_router)
app.include_router(analyst_router)
app.include_router(platform_router)
app.include_router(research_router)
app.include_router(recommendation_router)


def sha256_json(value: dict) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def ensure_sensor(db: Session, sensor_id: str, kind: str, *, reported_live: bool = False):
    sensor = db.get(Sensor, sensor_id)
    if sensor is None:
        sensor = Sensor(id=sensor_id, name=sensor_id, kind=kind, status='unverified')
        db.add(sensor)
    # In the unauthenticated starter an incoming event does NOT verify a live sensor.
    sensor.last_seen = utcnow()
    db.flush()
    return sensor


def serialize_alert(x: Alert):
    return {k: getattr(x, k) for k in ('id','sensor_id','flow_id','event_time','created_at','source_type','title','severity','status','origin','signature_id','model_version','raw_hash')}


def serialize_case(x: Case):
    return {k: getattr(x, k) for k in ('id','title','status','priority','owner','created_at','updated_at')}


def serialize_review(x: ReviewedLabel):
    return {k: getattr(x, k) for k in ('id','case_id','label','reviewer','notes','reviewed_at','approved_for_dataset')}


def serialize_audit_event(x: AuditEvent):
    return {k: getattr(x, k) for k in ('id','entity_type','entity_id','action','actor','at','details_json')}

@app.get('/api/v1/health')
def health():
    model = inference_availability()
    live_sensor = live_packet_sensor_status()
    sensor_status = (
        'local_full_packet_sensor_active'
        if live_sensor['active']
        else 'collector_software_ready_unverified'
    )
    return {'status':'ok', 'environment': os.getenv('XHNIDS_ENV','development'),
            'model_status':model.status, 'sensors':sensor_status,
            'message':'Telemetry/cases MVP; no ML detection claimed.'}

@app.get('/api/v1/stats')
def stats(db: Session = Depends(get_db)):
    flows = db.scalar(select(func.count()).select_from(Flow)) or 0
    alerts = db.scalar(select(func.count()).select_from(Alert)) or 0
    cases = db.scalar(select(func.count()).select_from(Case)) or 0
    fixtures = db.scalar(select(func.count()).select_from(Alert).where(Alert.origin=='fixture')) or 0
    return {'flows_observed':flows, 'alerts_total':alerts, 'alerts_fixture':fixtures,
            'alerts_non_fixture':alerts-fixtures, 'cases_total':cases, 'model_ready':False}

@app.post('/api/v1/flows', status_code=201)
def ingest_flow(payload: FlowIn, db: Session = Depends(get_db)):
    if payload.origin != 'fixture':
        raise HTTPException(403, 'Non-fixture telemetry must use the authenticated collector API')
    if db.scalar(select(Flow.id).where(Flow.event_id == payload.event_id)) is not None:
        raise HTTPException(409,'Duplicate event_id')
    ensure_sensor(db, payload.sensor_id, 'flow')
    values = payload.model_dump()
    flow = Flow(**{k:v for k,v in values.items() if k in Flow.__table__.columns.keys()})
    db.add(flow)
    db.commit()
    result = predict_normalized_flow(values)
    if isinstance(result, dict):
        try:
            from .services.decision_fusion import decision_readiness, evaluate_decision
            from .services.decision_snapshots import persist_decision_snapshot
            if decision_readiness().get("decision_enabled"):
                input_bytes = json.dumps(values, sort_keys=True, default=str).encode()
                input_hash = hashlib.sha256(input_bytes).hexdigest()
                feature_hash = hashlib.sha256(b"benchmark_compat/1.0").hexdigest()
                decision_payload = evaluate_decision(
                    result,
                    input_hash=input_hash,
                    feature_contract_hash=feature_hash,
                    source_refs=[f"flow:{flow.event_id}"],
                )
                snapshot = persist_decision_snapshot(db, decision_payload)
                pred_class = decision_payload.get('predicted_class') or result.get('predicted_class')
                disp_state = decision_payload.get('display_state')
                alert_created = False
                if disp_state == 'known_attack' or (pred_class and pred_class not in ('Normal', 'benign')):
                    alert_created = True
                    sev = str(decision_payload.get('correlated_severity') or 'high').lower()
                    if sev not in ('low', 'medium', 'high', 'critical'):
                        sev = 'high'
                    attack_name = pred_class if (pred_class and pred_class not in ('Normal', 'benign')) else "Known Exploit / Attack Signature"
                    alert = Alert(
                        sensor_id=flow.sensor_id,
                        flow_id=flow.id,
                        event_time=flow.ts,
                        source_type='model',
                        title=f"Detected Attack: {attack_name}",
                        severity=sev,
                        status='new',
                        origin=flow.origin,
                        model_version=str(decision_payload.get('model_bundle_id') or 'hybrid-v6'),
                        raw_hash=input_hash,
                    )
                    db.add(alert)

                db.commit()
                return {
                    'flow_id': flow.id, 'event_id': flow.event_id, 'origin': flow.origin,
                    'inference_status': 'serving',
                    'predicted_class': pred_class,
                    'confidence': result.get('confidence'),
                    'decision_snapshot_id': snapshot.snapshot_id,
                    'display_state': disp_state,
                    'correlated_severity': decision_payload.get('correlated_severity'),
                    'reason': 'Frozen inference and Level 5 decision snapshot completed.',
                    'alert_created': alert_created,
                }
        except Exception:
            pass
        return {
            'flow_id': flow.id, 'event_id': flow.event_id, 'origin': flow.origin,
            'inference_status': 'serving',
            'predicted_class': result.get('predicted_class'),
            'confidence': result.get('confidence'),
            'reason': 'Frozen inference completed.',
            'alert_created': False,
        }
    return {'flow_id':flow.id, 'event_id':flow.event_id, 'origin':flow.origin,
            'inference_status':result.status,'reason':result.reason,'alert_created':False}

@app.post('/api/v1/suricata')
def ingest_suricata(payload: dict[str,Any], db: Session = Depends(get_db)):
    if payload.get('fixture') is not True:
        raise HTTPException(403, 'Non-fixture Suricata telemetry must use the authenticated collector API')
    if payload.get('event_type') != 'alert':
        return {'status':'ignored_non_alert','alert_created':False}
    event = payload.get('alert')
    if not isinstance(event, dict) or 'signature' not in event or 'signature_id' not in event:
        raise HTTPException(422,'Suricata alert object requires signature and signature_id')
    timestamp = payload.get('timestamp')
    try:
        event_dt = datetime.fromisoformat(str(timestamp).replace('Z','+00:00'))
        if event_dt.tzinfo is None or event_dt.utcoffset() is None:
            raise ValueError('Timezone required')
    except (ValueError, TypeError):
        raise HTTPException(422,'Valid timezone-aware timestamp required')
    origin = 'fixture' if payload.get('fixture') is True else 'sensor'
    sensor_id = str(payload.get('sensor_id','suricata-local'))[:80]
    ensure_sensor(db,sensor_id,'suricata')
    sev = event.get('severity', 3)
    severity = 'high' if sev == 1 else 'medium' if sev == 2 else 'low'
    fingerprint = sha256_json(payload)
    existing = db.scalar(select(Alert).where(Alert.raw_hash==fingerprint,Alert.sensor_id==sensor_id,Alert.source_type=='suricata'))
    if existing:
        return {'status':'duplicate','alert_created':False,'alert_id':existing.id}
    alert = Alert(sensor_id=sensor_id, event_time=event_dt, source_type='suricata',
                  title=str(event['signature'])[:350], severity=severity, origin=origin,
                  signature_id=str(event['signature_id']),raw_hash=fingerprint)
    db.add(alert)
    db.commit()
    return {'status':'stored_signature_evidence','alert_created':True,'alert_id':alert.id,
            'origin':origin,'source_type':'suricata', 'model_scored':False}

@app.get('/api/v1/alerts')
def list_alerts(limit: int = 100, db: Session = Depends(get_db)):
    if limit < 1 or limit > 500: raise HTTPException(422,'limit must be between 1 and 500')
    return [serialize_alert(a) for a in db.scalars(select(Alert).order_by(Alert.id.desc()).limit(limit)).all()]

@app.post('/api/v1/cases', status_code=201)
def create_case(payload: CaseIn, db: Session = Depends(get_db)):
    if payload.alert_id is not None and db.get(Alert,payload.alert_id) is None:
        raise HTTPException(404,'alert not found')
    case=Case(title=payload.title,priority=payload.priority,owner=payload.owner)
    db.add(case);db.flush()
    if payload.alert_id is not None: db.add(CaseAlert(case_id=case.id, alert_id=payload.alert_id))
    db.add(AuditEvent(entity_type='case',entity_id=str(case.id),action='created',actor=payload.actor,
                      details_json=json.dumps({'alert_id':payload.alert_id})))
    db.commit();return serialize_case(case)

@app.get('/api/v1/cases')
def list_cases(db: Session = Depends(get_db)):
    return [serialize_case(c) for c in db.scalars(select(Case).order_by(Case.id.desc()).limit(250)).all()]

@app.get('/api/v1/cases/{case_id}')
def get_case(case_id: int, db: Session = Depends(get_db)):
    case=db.get(Case,case_id)
    if not case: raise HTTPException(404,'case not found')
    linked_alerts=db.scalars(
        select(Alert)
        .join(CaseAlert, CaseAlert.alert_id == Alert.id)
        .where(CaseAlert.case_id == case_id)
        .order_by(Alert.event_time.desc())
    ).all()
    reviews=db.scalars(
        select(ReviewedLabel)
        .where(ReviewedLabel.case_id == case_id)
        .order_by(ReviewedLabel.id.asc())
    ).all()
    audit_events=db.scalars(
        select(AuditEvent)
        .where(AuditEvent.entity_type == 'case', AuditEvent.entity_id == str(case_id))
        .order_by(AuditEvent.id.asc())
    ).all()
    return {
        **serialize_case(case),
        'linked_alerts':[serialize_alert(alert) for alert in linked_alerts],
        'reviews':[serialize_review(review) for review in reviews],
        'audit_events':[serialize_audit_event(event) for event in audit_events],
    }

@app.patch('/api/v1/cases/{case_id}')
def update_case(case_id: int, payload: CaseUpdate, db: Session=Depends(get_db)):
    case=db.get(Case,case_id)
    if not case: raise HTTPException(404,'case not found')
    case.status=payload.status;case.owner=payload.owner;case.updated_at=utcnow()
    db.add(AuditEvent(entity_type='case',entity_id=str(case.id),action='updated',actor=payload.actor,
                      details_json=json.dumps({'status':payload.status,'owner':payload.owner})))
    db.commit();return serialize_case(case)

@app.delete('/api/v1/cases/{case_id}', status_code=204)
def delete_case(case_id: int, db: Session = Depends(get_db)):
    """Delete an investigation while preserving its append-only deletion audit."""
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(404, 'case not found')
    db.execute(delete(CaseAlert).where(CaseAlert.case_id == case_id))
    db.execute(delete(ReviewedLabel).where(ReviewedLabel.case_id == case_id))
    db.add(AuditEvent(
        entity_type='case',
        entity_id=str(case_id),
        action='deleted',
        actor='local-analyst',
        details_json=json.dumps({'title': case.title, 'status': case.status}),
    ))
    db.delete(case)
    db.commit()
    return None

@app.post('/api/v1/cases/{case_id}/labels',status_code=201)
def review_case(case_id: int, payload: LabelIn, db: Session=Depends(get_db)):
    if db.get(Case,case_id) is None: raise HTTPException(404,'case not found')
    rec=ReviewedLabel(case_id=case_id,label=payload.label,reviewer=payload.reviewer,notes=payload.notes,
                      approved_for_dataset=False)
    db.add(rec)
    db.add(AuditEvent(entity_type='case',entity_id=str(case_id),action='reviewed',actor=payload.reviewer,
                      details_json=json.dumps({'label':payload.label,'approved_for_dataset':False})))
    db.commit()
    return {'review_id':rec.id,'case_id':case_id,'label':rec.label,
            'approved_for_dataset':False, 'retraining_triggered':False}
