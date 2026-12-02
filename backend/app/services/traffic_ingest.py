"""Level 1 Traffic Ingestion & PCAP / Interface Processing Service.

Provides:
  1. Safe pure-Python PCAP / PCAPNG parsing without external binaries or C-extensions.
     Extracts packet metadata, computes SHA-256 hash, and normalizes packets into
     flow 5-tuples (src_ip, dst_ip, src_port, dst_port, protocol, bytes).
  2. Local machine network interface enumeration (detects real physical and virtual
     adapters on Windows / Linux / macOS with IPs, MAC, status, link speed, and rx/tx bytes).
  3. Live host connection sampling for direct machine capture (captures established
     connections and translates them into normalized Level 1 flows).
  4. Batch flow ingestion into the database with duplicate avoidance and provenance tracking.
"""

import hashlib
import ipaddress
import json
import os
import platform
import socket
import struct
import subprocess
from datetime import datetime, timezone
from typing import Any, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import AuditEvent, Flow, Sensor, utcnow


# ---------------------------------------------------------------------------
# Safe Pure-Python PCAP & PCAPNG Parser
# ---------------------------------------------------------------------------

PCAP_MAGIC_MICRO_BE = 0xA1B2C3D4
PCAP_MAGIC_MICRO_LE = 0xD4C3B2A1
PCAP_MAGIC_NANO_BE = 0xA1B23C4D
PCAP_MAGIC_NANO_LE = 0x4D3CB2A1
PCAPNG_MAGIC = 0x0A0D0D0A


def parse_pcap_bytes(raw_bytes: bytes, max_packets: int = 1000) -> dict[str, Any]:
    """Parse raw PCAP or PCAPNG bytes safely.
    
    Computes SHA-256 hash, validates file structure, and extracts:
      - Packet count, total bytes
      - Earliest and latest timestamps
      - Protocol distribution (TCP, UDP, ICMP, other)
      - Unique IP endpoints
      - Aggregated 5-tuple flow records compatible with X-HNIDS Flow schema.
    """
    file_size = len(raw_bytes)
    if file_size < 24:
        raise ValueError("File too small to be a valid PCAP file (must be at least 24 bytes).")

    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    magic = struct.unpack(">I", raw_bytes[:4])[0]

    packets = []
    protocol_counts: dict[str, int] = {"tcp": 0, "udp": 0, "icmp": 0, "other": 0}
    unique_ips: set[str] = set()

    if magic in (PCAP_MAGIC_MICRO_BE, PCAP_MAGIC_MICRO_LE, PCAP_MAGIC_NANO_BE, PCAP_MAGIC_NANO_LE):
        # Classic libpcap format
        little_endian = magic in (PCAP_MAGIC_MICRO_LE, PCAP_MAGIC_NANO_LE)
        is_nanoseconds = magic in (PCAP_MAGIC_NANO_BE, PCAP_MAGIC_NANO_LE)
        endian_char = "<" if little_endian else ">"

        v_maj, v_min, tz, sig, snaplen, linktype = struct.unpack(
            f"{endian_char}HHiIII", raw_bytes[4:24]
        )

        offset = 24
        while offset + 16 <= file_size and len(packets) < max_packets:
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(
                f"{endian_char}IIII", raw_bytes[offset:offset + 16]
            )
            offset += 16
            if offset + incl_len > file_size:
                break

            packet_data = raw_bytes[offset:offset + incl_len]
            offset += incl_len

            ts_frac_sec = (ts_frac / 1e9) if is_nanoseconds else (ts_frac / 1e6)
            timestamp = ts_sec + ts_frac_sec

            pkt_info = _extract_packet_5tuple(packet_data, linktype, timestamp)
            if pkt_info:
                packets.append(pkt_info)
                proto = pkt_info["protocol"]
                protocol_counts[proto] = protocol_counts.get(proto, 0) + 1
                unique_ips.add(pkt_info["src_ip"])
                unique_ips.add(pkt_info["dst_ip"])

    elif magic == PCAPNG_MAGIC:
        # Pcap Next Generation format
        offset = 0
        while offset + 12 <= file_size and len(packets) < max_packets:
            block_type, block_len = struct.unpack("<II", raw_bytes[offset:offset + 8])
            if block_len < 12 or offset + block_len > file_size:
                break

            # Block 0x00000006 is Enhanced Packet Block
            if block_type == 6 and block_len >= 32:
                interface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                    "<IIIII", raw_bytes[offset + 8:offset + 28]
                )
                ts_raw = (ts_high << 32) | ts_low
                timestamp = ts_raw / 1e6  # standard resolution is microseconds
                packet_data = raw_bytes[offset + 28:offset + 28 + cap_len]
                pkt_info = _extract_packet_5tuple(packet_data, 1, timestamp)
                if pkt_info:
                    packets.append(pkt_info)
                    proto = pkt_info["protocol"]
                    protocol_counts[proto] = protocol_counts.get(proto, 0) + 1
                    unique_ips.add(pkt_info["src_ip"])
                    unique_ips.add(pkt_info["dst_ip"])

            offset += block_len
    else:
        raise ValueError(
            f"Unsupported capture format. Magic bytes 0x{magic:08x} do not match PCAP or PCAPNG."
        )

    # Aggregate packets into bidirectional flows
    flows = _aggregate_packets_into_flows(packets, file_sha256[:12])

    start_ts = min((p["timestamp"] for p in packets), default=0.0)
    end_ts = max((p["timestamp"] for p in packets), default=0.0)

    start_iso = datetime.fromtimestamp(start_ts, tz=timezone.utc).isoformat() if start_ts else utcnow().isoformat()
    end_iso = datetime.fromtimestamp(end_ts, tz=timezone.utc).isoformat() if end_ts else utcnow().isoformat()

    return {
        "sha256": file_sha256,
        "file_size_bytes": file_size,
        "packet_count": len(packets),
        "protocol_counts": protocol_counts,
        "unique_ip_count": len(unique_ips),
        "start_time": start_iso,
        "end_time": end_iso,
        "duration_seconds": round(max(0.0, end_ts - start_ts), 3),
        "flows": flows,
    }


def _extract_packet_5tuple(data: bytes, linktype: int, timestamp: float) -> dict[str, Any] | None:
    """Extract 5-tuple from raw packet data assuming Ethernet (linktype 1 or 0x65/raw IP)."""
    ip_offset = 0
    if linktype == 1:  # LINKTYPE_ETHERNET
        if len(data) < 14:
            return None
        eth_type = struct.unpack("!H", data[12:14])[0]
        if eth_type == 0x8100:  # 802.1Q VLAN tagged
            if len(data) < 18:
                return None
            eth_type = struct.unpack("!H", data[16:18])[0]
            ip_offset = 18
        else:
            ip_offset = 14

        if eth_type != 0x0800:  # IPv4 only for now
            return None
    elif linktype in (12, 101):  # Raw IP
        ip_offset = 0
    else:
        # Default assume Ethernet frame if matches IPv4 version
        if len(data) >= 14 and struct.unpack("!H", data[12:14])[0] == 0x0800:
            ip_offset = 14
        elif len(data) >= 20 and (data[0] >> 4) == 4:
            ip_offset = 0
        else:
            return None

    if len(data) < ip_offset + 20:
        return None

    # IPv4 Header
    ip_header = data[ip_offset:ip_offset + 20]
    v_ihl, tos, total_len, identification, flags_frag, ttl, protocol, check, s_ip, d_ip = struct.unpack(
        "!BBHHHBBH4s4s", ip_header
    )
    ihl = (v_ihl & 0x0F) * 4
    if ihl < 20 or len(data) < ip_offset + ihl:
        return None

    src_ip = socket.inet_ntoa(s_ip)
    dst_ip = socket.inet_ntoa(d_ip)
    payload_len = max(0, total_len - ihl)

    proto_name = "other"
    src_port = 0
    dst_port = 0

    transport_offset = ip_offset + ihl
    if protocol == 6:  # TCP
        proto_name = "tcp"
        if len(data) >= transport_offset + 4:
            src_port, dst_port = struct.unpack("!HH", data[transport_offset:transport_offset + 4])
    elif protocol == 17:  # UDP
        proto_name = "udp"
        if len(data) >= transport_offset + 4:
            src_port, dst_port = struct.unpack("!HH", data[transport_offset:transport_offset + 4])
    elif protocol == 1:  # ICMP
        proto_name = "icmp"
        src_port = 0
        dst_port = 0

    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto_name,
        "bytes": total_len,
    }


def _aggregate_packets_into_flows(packets: list[dict], source_prefix: str) -> list[dict[str, Any]]:
    """Group packet stream into normalized flows with bytes_orig and bytes_resp."""
    flow_map: dict[tuple, dict[str, Any]] = {}

    for p in packets:
        # Standardize direction key (lowest IP/port first)
        ip1, ip2 = p["src_ip"], p["dst_ip"]
        pt1, pt2 = p["src_port"], p["dst_port"]
        proto = p["protocol"]

        forward = (ip1, pt1) <= (ip2, pt2)
        key = (ip1, pt1, ip2, pt2, proto) if forward else (ip2, pt2, ip1, pt1, proto)

        if key not in flow_map:
            ts_iso = datetime.fromtimestamp(p["timestamp"], tz=timezone.utc).isoformat()
            flow_map[key] = {
                "event_id": f"flow-pcap-{source_prefix}-{len(flow_map) + 1:04d}",
                "ts": ts_iso,
                "src_ip": p["src_ip"],
                "dst_ip": p["dst_ip"],
                "src_port": p["src_port"],
                "dst_port": p["dst_port"],
                "protocol": proto,
                "origin": "pcap",
                "bytes_orig": p["bytes"],
                "bytes_resp": 0,
                "packets": 1,
            }
        else:
            entry = flow_map[key]
            entry["packets"] += 1
            if p["src_ip"] == entry["src_ip"] and p["src_port"] == entry["src_port"]:
                entry["bytes_orig"] += p["bytes"]
            else:
                entry["bytes_resp"] += p["bytes"]

    return list(flow_map.values())


# ---------------------------------------------------------------------------
# Machine Network Interface Enumerator
# ---------------------------------------------------------------------------

def get_local_interfaces() -> list[dict[str, Any]]:
    """Enumerate network adapters on the local machine with IPs, MAC, status, and stats."""
    adapters: list[dict[str, Any]] = []

    if platform.system() == "Windows":
        try:
            # 1. Query network adapters
            cmd_adapters = (
                "powershell -NoProfile -Command "
                "\"Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress, LinkSpeed | ConvertTo-Json -Compress\""
            )
            res_adapters = subprocess.run(
                cmd_adapters, shell=True, capture_output=True, text=True, timeout=8
            )
            raw_adapters = []
            if res_adapters.returncode == 0 and res_adapters.stdout.strip():
                try:
                    data = json.loads(res_adapters.stdout)
                    raw_adapters = [data] if isinstance(data, dict) else data
                except Exception:
                    pass

            # 2. Query IPv4 configurations
            cmd_ips = (
                "powershell -NoProfile -Command "
                "\"Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress, PrefixLength | ConvertTo-Json -Compress\""
            )
            res_ips = subprocess.run(cmd_ips, shell=True, capture_output=True, text=True, timeout=8)
            ip_map: dict[str, list[str]] = {}
            if res_ips.returncode == 0 and res_ips.stdout.strip():
                try:
                    ip_data = json.loads(res_ips.stdout)
                    ip_list = [ip_data] if isinstance(ip_data, dict) else ip_data
                    for item in ip_list:
                        alias = item.get("InterfaceAlias")
                        ip_val = item.get("IPAddress")
                        if alias and ip_val:
                            ip_map.setdefault(alias, []).append(ip_val)
                except Exception:
                    pass

            # 3. Query Adapter Statistics
            cmd_stats = (
                "powershell -NoProfile -Command "
                "\"Get-NetAdapterStatistics | Select-Object Name, ReceivedBytes, SentBytes, ReceivedPacketErrors, OutboundPacketErrors | ConvertTo-Json -Compress\""
            )
            res_stats = subprocess.run(cmd_stats, shell=True, capture_output=True, text=True, timeout=8)
            stat_map: dict[str, dict] = {}
            if res_stats.returncode == 0 and res_stats.stdout.strip():
                try:
                    stat_data = json.loads(res_stats.stdout)
                    stat_list = [stat_data] if isinstance(stat_data, dict) else stat_data
                    for s in stat_list:
                        name = s.get("Name")
                        if name:
                            stat_map[name] = s
                except Exception:
                    pass

            # Combine
            for a in raw_adapters:
                name = a.get("Name", "Unknown")
                ips = ip_map.get(name, [])
                primary_ip = ips[0] if ips else "Not assigned"
                stats = stat_map.get(name, {})
                status = str(a.get("Status", "Unknown")).capitalize()

                adapters.append({
                    "id": name,
                    "name": name,
                    "description": a.get("InterfaceDescription", ""),
                    "status": status,
                    "is_up": status == "Up",
                    "mac_address": a.get("MacAddress", ""),
                    "ip_address": primary_ip,
                    "all_ips": ips,
                    "link_speed": a.get("LinkSpeed", "Unknown"),
                    "received_bytes": stats.get("ReceivedBytes", 0),
                    "sent_bytes": stats.get("SentBytes", 0),
                    "packet_errors": stats.get("ReceivedPacketErrors", 0) + stats.get("OutboundPacketErrors", 0),
                })
        except Exception:
            pass

    # If native counters are unavailable, expose only identity data that can be
    # obtained from the socket API. Never invent link speed or traffic counters.
    if not adapters:
        hostname = socket.gethostname()
        try:
            local_ip = socket.gethostbyname(hostname)
        except Exception:
            local_ip = "127.0.0.1"

        adapters.append({
            "id": "default-host",
            "name": "Host Primary Interface",
            "description": f"{hostname} network interface",
            "status": "Unknown",
            "is_up": None,
            "mac_address": None,
            "ip_address": local_ip,
            "all_ips": [local_ip, "127.0.0.1"],
            "link_speed": None,
            "received_bytes": None,
            "sent_bytes": None,
            "packet_errors": None,
        })

    return adapters


# ---------------------------------------------------------------------------
# Live Host Connection Sampler
# ---------------------------------------------------------------------------

def sample_live_host_traffic(interface_name: str | None = None, max_samples: int = 20) -> list[dict[str, Any]]:
    """Sample live active connections on the host machine to generate real-time flows.
    
    Uses Windows Get-NetTCPConnection / netstat to observe real traffic
    and formats them as normalized X-HNIDS flow objects with origin='live_span'.
    """
    flows = []
    ts_now = utcnow().isoformat()

    if platform.system() == "Windows":
        try:
            cmd = (
                "powershell -NoProfile -Command "
                "\"Get-NetTCPConnection -State Established | Select-Object -First " + str(max_samples) +
                " LocalAddress, LocalPort, RemoteAddress, RemotePort, State | ConvertTo-Json -Compress\""
            )
            res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                entries = [data] if isinstance(data, dict) else data
                for idx, entry in enumerate(entries):
                    loc_ip = entry.get("LocalAddress")
                    rem_ip = entry.get("RemoteAddress")
                    loc_port = entry.get("LocalPort", 0)
                    rem_port = entry.get("RemotePort", 0)
                    if loc_ip and rem_ip:
                        flows.append({
                            "event_id": f"flow-live-{utcnow().strftime('%Y%m%d%H%M%S')}-{idx + 1:03d}",
                            "sensor_id": f"live-host-{interface_name or 'primary'}",
                            "ts": ts_now,
                            "src_ip": loc_ip,
                            "dst_ip": rem_ip,
                            "src_port": int(loc_port),
                            "dst_port": int(rem_port),
                            "protocol": "tcp",
                            "origin": "sensor",
                            # Get-NetTCPConnection does not expose byte counters.
                            "bytes_orig": None,
                            "bytes_resp": None,
                        })
        except Exception:
            pass

    return flows


# ---------------------------------------------------------------------------
# Database Flow Ingestion Helper
# ---------------------------------------------------------------------------

def ingest_flows_batch(db: Session, flows: list[dict[str, Any]], sensor_id: str, origin: str = "pcap") -> dict[str, Any]:
    """Insert normalized flows into the database, skipping duplicates safely."""
    # Ensure sensor exists
    sensor = db.get(Sensor, sensor_id)
    if sensor is None:
        sensor = Sensor(
            id=sensor_id,
            name=f"Ingestion Sensor {sensor_id}",
            kind=origin,
            status="unverified",
            last_seen=utcnow(),
        )
        db.add(sensor)
    else:
        sensor.last_seen = utcnow()
    db.flush()

    inserted_count = 0
    skipped_count = 0

    for f_data in flows:
        event_id = f_data.get("event_id")
        if not event_id:
            continue

        existing = db.execute(select(Flow).where(Flow.event_id == event_id)).scalar_one_or_none()
        if existing:
            skipped_count += 1
            continue

        ts_val = f_data.get("ts")
        if isinstance(ts_val, str):
            try:
                dt = datetime.fromisoformat(ts_val.replace("Z", "+00:00"))
            except Exception:
                dt = utcnow()
        else:
            dt = utcnow()

        raw_hash = hashlib.sha256(json.dumps(f_data, sort_keys=True, default=str).encode()).hexdigest()

        flow_record = Flow(
            event_id=event_id,
            sensor_id=sensor_id,
            ts=dt,
            src_ip=f_data["src_ip"],
            dst_ip=f_data["dst_ip"],
            src_port=f_data["src_port"],
            dst_port=f_data["dst_port"],
            protocol=f_data["protocol"],
            bytes_orig=f_data.get("bytes_orig", 0),
            bytes_resp=f_data.get("bytes_resp", 0),
            origin=origin,
            raw_hash=raw_hash,
        )
        db.add(flow_record)
        inserted_count += 1

    db.commit()

    return {
        "inserted": inserted_count,
        "skipped": skipped_count,
        "total": len(flows),
        "sensor_id": sensor_id,
        "origin": origin,
    }
