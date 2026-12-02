#!/usr/bin/env python3
"""Explicitly synthetic FIXTURE events for local UI walkthrough; no traffic or attacks."""
import json
import os
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone

API = os.getenv('XHNIDS_API', 'http://127.0.0.1:8000')
ROOT = Path(__file__).resolve().parents[1]

def post(endpoint, data):
    request = urllib.request.Request(API + endpoint, data=json.dumps(data).encode(),
                                     headers={'Content-Type':'application/json'},method='POST')
    try:
        with urllib.request.urlopen(request,timeout=8) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        return {'error':e.code,'reason':e.read().decode()}

if __name__=='__main__':
    data=json.loads((ROOT/'examples/suricata_alert.json').read_text())
    data['sensor_id']='fixture-suricata'
    data['fixture']=True
    print('Posting SYNTHETIC FIXTURE, not performing attack or sending network traffic')
    print(post('/api/v1/suricata',data))
    flow={'event_id':'fixture-flow-001','sensor_id':'fixture-zeek','ts':'2026-10-26T10:00:00Z',
          'flow_id':'Cfixture0123','src_ip':'192.168.56.10','dst_ip':'192.168.56.20',
          'src_port':45100,'dst_port':443,'protocol':'tcp','duration_s':0.65,
          'bytes_orig':180,'bytes_resp':560,'pkts_orig':5,'pkts_resp':4,
          'service':'ssl','origin':'fixture','schema_version':'1.0'}
    print(post('/api/v1/flows',flow))
    print('The UI should show origin=FIXTURE and model not configured.')
