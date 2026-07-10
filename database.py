"""
GHOSTNET — Banco de Dados (SQLAlchemy)
"""

from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import json

db = SQLAlchemy()


# ─────────────────────────────────────────────
#  MODELOS
# ─────────────────────────────────────────────

class TraceResult(db.Model):
    """Resultado completo de rastreio — armazenado para histórico e análise de IA."""
    __tablename__ = "trace_results"

    id          = db.Column(db.Integer, primary_key=True)
    ip          = db.Column(db.String(64), nullable=False, index=True)
    target_raw  = db.Column(db.String(256))          # domínio original se aplicável
    timestamp   = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    # Geo
    country     = db.Column(db.String(128))
    country_code= db.Column(db.String(8))
    region      = db.Column(db.String(128))
    city        = db.Column(db.String(128))
    zip_code    = db.Column(db.String(32))
    lat         = db.Column(db.Float)
    lon         = db.Column(db.Float)
    timezone    = db.Column(db.String(64))
    continent   = db.Column(db.String(64))

    # Rede
    isp         = db.Column(db.String(256))
    org         = db.Column(db.String(256))
    asn         = db.Column(db.String(32))
    hostname    = db.Column(db.String(256))
    connection_type = db.Column(db.String(64))
    usage_type  = db.Column(db.String(64))

    # Ameaças
    fraud_score = db.Column(db.Integer, default=0)
    vpn         = db.Column(db.Boolean, default=False)
    tor         = db.Column(db.Boolean, default=False)
    proxy       = db.Column(db.Boolean, default=False)
    hosting     = db.Column(db.Boolean, default=False)
    mobile      = db.Column(db.Boolean, default=False)
    blacklisted = db.Column(db.Boolean, default=False)
    abuse_confidence = db.Column(db.Integer, default=0)

    # JSON blobs
    traceroute_json = db.Column(db.Text)    # lista de hops
    ports_json      = db.Column(db.Text)    # scan de portas
    shodan_json     = db.Column(db.Text)    # dados Shodan
    virustotal_json = db.Column(db.Text)    # dados VirusTotal
    full_json       = db.Column(db.Text)    # payload completo

    # Latência
    query_time  = db.Column(db.Integer)     # ms
    packet_loss = db.Column(db.Float, default=0.0)

    def to_dict(self):
        d = {c.name: getattr(self, c.name) for c in self.__table__.columns}
        d["timestamp"] = self.timestamp.isoformat() if self.timestamp else None
        for field in ("traceroute_json", "ports_json", "shodan_json", "virustotal_json"):
            try:
                d[field.replace("_json","")] = json.loads(d.pop(field) or "[]")
            except Exception:
                d[field.replace("_json","")] = []
        try:
            d["full"] = json.loads(d.pop("full_json") or "{}")
        except Exception:
            d.pop("full_json", None)
        return d


class IPLocationHistory(db.Model):
    """Histórico de localizações para análise temporal e mapa 3D."""
    __tablename__ = "ip_location_history"

    id          = db.Column(db.Integer, primary_key=True)
    ip          = db.Column(db.String(64), nullable=False, index=True)
    timestamp   = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    lat         = db.Column(db.Float, nullable=False)
    lon         = db.Column(db.Float, nullable=False)
    city        = db.Column(db.String(128))
    country     = db.Column(db.String(128))
    country_code= db.Column(db.String(8))
    isp         = db.Column(db.String(256))
    source      = db.Column(db.String(32), default="trace")   # trace | monitor | webhook

    def to_dict(self):
        return {
            "id": self.id, "ip": self.ip,
            "timestamp": self.timestamp.isoformat(),
            "lat": self.lat, "lon": self.lon,
            "city": self.city, "country": self.country,
            "country_code": self.country_code,
            "isp": self.isp, "source": self.source,
        }


class MonitorJob(db.Model):
    """Jobs de monitoramento contínuo de IP."""
    __tablename__ = "monitor_jobs"

    id          = db.Column(db.Integer, primary_key=True)
    ip          = db.Column(db.String(64), nullable=False, index=True)
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    last_check  = db.Column(db.DateTime)
    active      = db.Column(db.Boolean, default=True)
    interval    = db.Column(db.Integer, default=60)  # segundos
    webhook_url = db.Column(db.String(512))
    alert_on_change = db.Column(db.Boolean, default=True)
    last_location   = db.Column(db.String(256))
    check_count     = db.Column(db.Integer, default=0)
    change_count    = db.Column(db.Integer, default=0)

    def to_dict(self):
        return {c.name: getattr(self, c.name) for c in self.__table__.columns}


class PredictionCache(db.Model):
    """Cache de previsões de IA para reutilização."""
    __tablename__ = "prediction_cache"

    id          = db.Column(db.Integer, primary_key=True)
    ip          = db.Column(db.String(64), nullable=False, index=True)
    target_date = db.Column(db.String(32))
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    result_json = db.Column(db.Text)
    model_used  = db.Column(db.String(64))
    confidence  = db.Column(db.Float)

    def to_dict(self):
        d = {c.name: getattr(self, c.name) for c in self.__table__.columns}
        try: d["result"] = json.loads(d.pop("result_json") or "{}")
        except: d.pop("result_json", None)
        return d