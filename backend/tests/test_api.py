from datetime import datetime, timezone

def flow_payload(event_id='flow-test-0001'):
    return {'event_id': event_id,'sensor_id':'test-sensor','ts':'2026-10-26T10:00:00Z',
            'src_ip':'192.168.56.10','dst_ip':'192.168.56.20','src_port':50001,'dst_port':443,
            'protocol':'tcp','origin':'fixture','bytes_orig':100,'bytes_resp':200}

def suri_payload():
    return {'timestamp':'2026-10-26T10:00:01+00:00','event_type':'alert','sensor_id':'test-suricata',
            'alert':{'signature_id':900001,'signature':'FIXTURE simulated signature event','severity':2},
            'fixture':True}

def test_health_no_false_model_claim(client):
    data=client.get('/api/v1/health').json()
    assert data['model_status']=='model_not_configured'

def test_flow_ack_does_not_claim_detection(client):
    r=client.post('/api/v1/flows',json=flow_payload())
    assert r.status_code==201,r.text
    assert r.json()['inference_status']=='model_not_configured'
    assert r.json()['alert_created'] is False
    assert client.post('/api/v1/flows',json=flow_payload()).status_code==409
    assert client.get('/api/v1/stats').json()['flows_observed']==1

def test_legacy_ingest_cannot_claim_live_sensor_origin(client):
    flow=flow_payload('flow-live-claim');flow['origin']='sensor'
    assert client.post('/api/v1/flows',json=flow).status_code==403
    suri=suri_payload();suri.pop('fixture')
    assert client.post('/api/v1/suricata',json=suri).status_code==403

def test_flow_rejects_invalid_network_and_time(client):
    x=flow_payload();x['src_ip']='not-an-ip'
    assert client.post('/api/v1/flows',json=x).status_code==422
    x=flow_payload();x['ts']='2026-10-26T12:00:00'
    assert client.post('/api/v1/flows',json=x).status_code==422

def test_suricata_eve_alert_and_dedup(client):
    r=client.post('/api/v1/suricata',json=suri_payload())
    assert r.status_code==200 and r.json()['model_scored'] is False
    assert r.json()['origin']=='fixture'
    assert client.post('/api/v1/suricata',json=suri_payload()).json()['status']=='duplicate'
    a=client.get('/api/v1/alerts').json()[0]
    assert a['source_type']=='suricata' and a['origin']=='fixture'
    assert a['severity']=='medium'

def test_suricata_non_alert_is_ignored(client):
    assert client.post('/api/v1/suricata',json={'event_type':'flow','fixture':True}).json()['alert_created'] is False

def test_analyst_review_is_never_auto_training(client):
    alert_id=client.post('/api/v1/suricata',json=suri_payload()).json()['alert_id']
    create=client.post('/api/v1/cases',json={'title':'Examine synthetic signature','alert_id':alert_id})
    assert create.status_code==201
    case_id=create.json()['id']
    patch=client.patch(f'/api/v1/cases/{case_id}',json={'status':'investigating','owner':'analystA'})
    assert patch.status_code==200
    r=client.post(f'/api/v1/cases/{case_id}/labels',json={
        'label':'false_positive','reviewer':'analystA','notes':'Fixture for documentation only'})
    assert r.status_code==201
    assert r.json()['approved_for_dataset'] is False
    assert r.json()['retraining_triggered'] is False
    detail=client.get(f'/api/v1/cases/{case_id}')
    assert detail.status_code==200
    body=detail.json()
    assert body['id']==case_id
    assert body['status']=='investigating'
    assert body['owner']=='analystA'
    assert body['linked_alerts'][0]['id']==alert_id
    assert body['reviews'][0]['label']=='false_positive'
    assert body['reviews'][0]['approved_for_dataset'] is False
    assert [event['action'] for event in body['audit_events']]==['created','updated','reviewed']

def test_case_detail_not_found(client):
    assert client.get('/api/v1/cases/999999').status_code==404

def test_case_delete_removes_investigation_but_not_linked_alert(client):
    alert_id = client.post('/api/v1/suricata', json=suri_payload()).json()['alert_id']
    case_id = client.post('/api/v1/cases', json={
        'title': 'Delete fixture investigation',
        'alert_id': alert_id,
    }).json()['id']
    response = client.delete(f'/api/v1/cases/{case_id}')
    assert response.status_code == 204
    assert client.get(f'/api/v1/cases/{case_id}').status_code == 404
    assert any(alert['id'] == alert_id for alert in client.get('/api/v1/alerts').json())
