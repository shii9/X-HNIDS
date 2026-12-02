from datetime import datetime
from ipaddress import ip_address
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator

class FlowIn(BaseModel):
    model_config = ConfigDict(extra='allow')
    event_id: str = Field(min_length=4, max_length=120)
    sensor_id: str = Field(min_length=2, max_length=80)
    ts: datetime
    flow_id: str | None = None
    src_ip: str
    dst_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(min_length=2, max_length=20)
    duration_s: float | None = Field(default=None, ge=0)
    bytes_orig: int | None = Field(default=None, ge=0)
    bytes_resp: int | None = Field(default=None, ge=0)
    pkts_orig: int | None = Field(default=None, ge=0)
    pkts_resp: int | None = Field(default=None, ge=0)
    service: str | None = None
    origin: Literal['sensor', 'pcap', 'fixture']
    raw_hash: str | None = None
    schema_version: Literal['1.0'] = '1.0'

    @field_validator('src_ip', 'dst_ip')
    @classmethod
    def check_ip(cls, value: str) -> str:
        ip_address(value)
        return value

    @field_validator('ts')
    @classmethod
    def check_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError('ts must have a timezone offset')
        return value

class CaseIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    priority: Literal['low', 'medium', 'high', 'critical'] = 'medium'
    owner: str | None = None
    alert_id: int | None = None
    actor: str = Field(min_length=2, default='local_analyst')

class CaseUpdate(BaseModel):
    status: Literal['open', 'investigating', 'closed']
    owner: str | None = None
    actor: str = Field(min_length=2, default='local_analyst')

class LabelIn(BaseModel):
    label: Literal['true_positive', 'false_positive', 'insufficient_evidence']
    reviewer: str = Field(min_length=2)
    notes: str = Field(min_length=5)
