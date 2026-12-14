"""
FeatureExtractor / FlowTracker
================================
NSL-KDD's features describe a *connection* (a flow), not a single packet —
and several of them (count, srv_count, serror_rate, same_srv_rate, the
dst_host_* group) are statistics computed over a short rolling window of
recent connections. A live sniffer only sees individual packets, so this
module reconstructs an approximate flow view in real time:

  - Packets are grouped into a "connection" keyed by
    (src_ip, dst_ip, src_port, dst_port, protocol).
  - A connection is considered "closed" (ready to score) after a short
    inactivity gap (FLOW_TIMEOUT) — at which point we emit one feature
    row summarizing that connection, the same shape the model expects.
  - Rolling 2-second and 100-connection windows are maintained per
    (src_ip) and (dst_ip) to approximate NSL-KDD's count/srv_count/
    dst_host_* statistical features.

This is a reasonable real-time approximation, not a byte-for-byte
reproduction of the original NSL-KDD feature generator (which was computed
offline over full pcap traces) — but it preserves the same feature
*meaning* so the trained model's patterns still apply.

NOTE (patched): same_srv_rate / diff_srv_rate / srv_count are now computed
using the raw destination PORT, not just the mapped NSL-KDD 'service' name.
Most high/uncommon ports all collapse into the generic 'other' service
label, which made a port scan (many distinct ports) look statistically
identical to repeated same-service traffic (i.e. a flood). Using the port
directly preserves the same feature *meaning* NSL-KDD intended --
"how many of my recent connections went to the same destination service"
-- while working correctly for ports the service map doesn't name.
"""

import time
from collections import defaultdict, deque

from utils.service_map import get_service_name

FLOW_TIMEOUT = 2.0          # seconds of inactivity before a connection is "closed"
RECENT_WINDOW_SECONDS = 2.0  # NSL-KDD's "count" = connections to same host in last 2s
RECENT_WINDOW_SIZE = 100      # NSL-KDD's "dst_host_count" = last 100 connections to that host


class Connection:
    """Accumulates packets belonging to one flow until it's closed."""

    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.service = get_service_name(dst_port)

        self.start_time = time.time()
        self.last_seen = self.start_time

        self.src_bytes = 0
        self.dst_bytes = 0
        self.packet_count = 0
        self.syn_count = 0
        self.synack_count = 0
        self.rst_count = 0
        self.fin_count = 0
        self.urgent_count = 0
        self.wrong_fragment = 0
        self.num_failed_logins = 0
        self.root_shell = 0

    def add_packet(self, size, direction, tcp_flags=None, is_fragment_error=False, urgent=False, payload=b""):
        self.last_seen = time.time()
        self.packet_count += 1
        if direction == "out":
            self.src_bytes += size
        else:
            self.dst_bytes += size

        if tcp_flags:
            if "S" in tcp_flags and "A" not in tcp_flags:
                self.syn_count += 1
            if "S" in tcp_flags and "A" in tcp_flags:
                self.synack_count += 1
            if "R" in tcp_flags:
                self.rst_count += 1
            if "F" in tcp_flags:
                self.fin_count += 1
        if urgent:
            self.urgent_count += 1
        if is_fragment_error:
            self.wrong_fragment += 1
        
        if b"Login incorrect" in payload:
            self.num_failed_logins += 1
        if b"root@" in payload:
            self.root_shell = 1

    def duration(self):
        return max(0.0, self.last_seen - self.start_time)

    def derive_flag(self):
        """Approximate NSL-KDD's connection 'flag' (connection status) field."""
        if self.rst_count > 0:
            return "RSTO" if self.synack_count > 0 else "RSTR"
        if self.synack_count > 0 and self.fin_count > 0:
            return "SF"       # normal established + closed connection
        if self.syn_count > 0 and self.synack_count == 0:
            return "S0"       # connection attempt, no reply -> classic port scan signature
        if self.synack_count > 0 and self.fin_count == 0:
            return "S1"
        return "SF"

    def is_expired(self, now):
        return (now - self.last_seen) > FLOW_TIMEOUT


class FlowTracker:
    """
    Tracks open connections, closes them after inactivity, and maintains
    rolling per-host statistics used to approximate NSL-KDD's count-based
    features (count, srv_count, dst_host_count, dst_host_srv_count, error
    rates, same/diff service rates).
    """

    def __init__(self):
        self.connections = {}  # key -> Connection

        # Rolling history of recently closed connections, per src_ip and dst_ip
        # Each entry: (timestamp, service_name, serror_flag, dst_port)
        self.recent_by_src = defaultdict(lambda: deque(maxlen=RECENT_WINDOW_SIZE))
        self.recent_by_dst = defaultdict(lambda: deque(maxlen=RECENT_WINDOW_SIZE))

    @staticmethod
    def _key(src_ip, dst_ip, src_port, dst_port, protocol):
        return (src_ip, dst_ip, src_port, dst_port, protocol)

    def handle_packet(self, src_ip, dst_ip, src_port, dst_port, protocol,
                       size, tcp_flags=None, is_fragment_error=False, urgent=False, payload=b""):
        """
        Feed one packet in. Returns a completed feature dict if this packet
        caused an *older* connection to be flushed (closed), else None.
        Call flush_expired() periodically (e.g. once per second) to also
        close idle connections that have no new traffic.
        """
        key = self._key(src_ip, dst_ip, src_port, dst_port, protocol)
        reverse_key = self._key(dst_ip, src_ip, dst_port, src_port, protocol)

        now = time.time()
        closed_feature_row = None

        # If this packet belongs to the reverse direction of an existing
        # connection, treat it as inbound traffic on that same flow.
        if key in self.connections:
            conn = self.connections[key]
            conn.add_packet(size, "out", tcp_flags, is_fragment_error, urgent, payload)
        elif reverse_key in self.connections:
            conn = self.connections[reverse_key]
            conn.add_packet(size, "in", tcp_flags, is_fragment_error, urgent, payload)
        else:
            conn = Connection(src_ip, dst_ip, src_port, dst_port, protocol)
            conn.add_packet(size, "out", tcp_flags, is_fragment_error, urgent, payload)
            self.connections[key] = conn

        return closed_feature_row

    def flush_expired_force(self):
        """Force-close ALL currently open connections, regardless of idle time.
        Used at the end of a PCAP replay where there's no 'live' future traffic
        left to naturally trigger a timeout."""
        closed_rows = []
        for k in list(self.connections.keys()):
            conn = self.connections.pop(k)
            row = self._build_feature_row(conn)
            self.recent_by_src[conn.src_ip].append((conn.last_seen, conn.service, row["_serror"], conn.dst_port))
            self.recent_by_dst[conn.dst_ip].append((conn.last_seen, conn.service, row["_serror"], conn.dst_port))
            closed_rows.append(row)
        return closed_rows

    def flush_expired(self):
        """Close any connections idle longer than FLOW_TIMEOUT and return their feature rows."""
        now = time.time()
        closed_rows = []
        expired_keys = [k for k, c in self.connections.items() if c.is_expired(now)]

        for k in expired_keys:
            conn = self.connections.pop(k)
            row = self._build_feature_row(conn)
            self.recent_by_src[conn.src_ip].append((conn.last_seen, conn.service, row["_serror"], conn.dst_port))
            self.recent_by_dst[conn.dst_ip].append((conn.last_seen, conn.service, row["_serror"], conn.dst_port))
            closed_rows.append(row)

        return closed_rows

    def _build_feature_row(self, conn: Connection):
        now = conn.last_seen
        src_history = self.recent_by_src[conn.src_ip]
        dst_history = self.recent_by_dst[conn.dst_ip]

        def windowed(history):
            return [h for h in history if now - h[0] <= RECENT_WINDOW_SECONDS]

        recent_src = windowed(src_history)
        recent_dst = windowed(dst_history)

        count = len(recent_src) + 1

        # "Same service" is now judged by matching destination PORT, not just
        # the mapped service name -- otherwise many distinct high/uncommon
        # ports (which all map to the generic 'other' label) look identical
        # to repeated traffic on one port, hiding a real port scan.
        srv_count = len([h for h in recent_src if h[3] == conn.dst_port]) + 1
        same_srv = srv_count
        diff_srv_rate = 1 - (same_srv / count) if count else 0

        serror_flag = 1 if conn.syn_count > 0 and conn.synack_count == 0 else 0
        serror_rate = (
            sum(1 for h in recent_src if h[2]) + serror_flag
        ) / count

        dst_host_count = len(dst_history) + 1
        dst_host_srv_count = len([h for h in dst_history if h[3] == conn.dst_port]) + 1

        protocol_name = {6: "tcp", 17: "udp", 1: "icmp"}.get(conn.protocol, "tcp")

        row = {
            "duration": round(conn.duration(), 4),
            "protocol_type": protocol_name,
            "service": conn.service,
            "flag": conn.derive_flag(),
            "src_bytes": conn.src_bytes,
            "dst_bytes": conn.dst_bytes,
            "byte_ratio": round(conn.src_bytes / conn.dst_bytes, 3) if conn.dst_bytes > 0 else float(conn.src_bytes),
            "byte_rate": round((conn.src_bytes + conn.dst_bytes) / conn.duration(), 3) if conn.duration() > 0 else float(conn.src_bytes + conn.dst_bytes),
            "land": 1 if conn.src_ip == conn.dst_ip and conn.src_port == conn.dst_port else 0,
            "wrong_fragment": conn.wrong_fragment,
            "urgent": conn.urgent_count,
            "hot": 0,
            "num_failed_logins": conn.num_failed_logins,
            "logged_in": 0,
            "num_compromised": 0,
            "root_shell": conn.root_shell,
            "su_attempted": 0,
            "num_root": 0,
            "num_file_creations": 0,
            "num_shells": 0,
            "num_access_files": 0,
            "num_outbound_cmds": 0,
            "is_host_login": 0,
            "is_guest_login": 0,
            "count": count,
            "srv_count": srv_count,
            "serror_rate": round(serror_rate, 3),
            "srv_serror_rate": round(serror_rate, 3),
            "rerror_rate": round(conn.rst_count / max(conn.packet_count, 1), 3),
            "srv_rerror_rate": round(conn.rst_count / max(conn.packet_count, 1), 3),
            "same_srv_rate": round(same_srv / count, 3),
            "diff_srv_rate": round(diff_srv_rate, 3),
            "srv_diff_host_rate": 0.0,
            "dst_host_count": dst_host_count,
            "dst_host_srv_count": dst_host_srv_count,
            "dst_host_same_srv_rate": round(dst_host_srv_count / dst_host_count, 3),
            "dst_host_diff_srv_rate": round(1 - (dst_host_srv_count / dst_host_count), 3),
            "dst_host_same_src_port_rate": 0.0,
            "dst_host_srv_diff_host_rate": 0.0,
            "dst_host_serror_rate": round(serror_rate, 3),
            "dst_host_srv_serror_rate": round(serror_rate, 3),
            "dst_host_rerror_rate": round(conn.rst_count / max(conn.packet_count, 1), 3),
            "dst_host_srv_rerror_rate": round(conn.rst_count / max(conn.packet_count, 1), 3),

            # Metadata for the dashboard (not model features, stripped before prediction)
            "_src_ip": conn.src_ip,
            "_dst_ip": conn.dst_ip,
            "_src_port": conn.src_port,
            "_dst_port": conn.dst_port,
            "_serror": bool(serror_flag),
        }
        return row
