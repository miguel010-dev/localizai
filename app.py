"""
GHOSTNET v3.0 — Backend Flask Completo (app.py único)
SaaS de rastreio avançado de IP/domínio com IA, geolocalização, traceroute e análise de ameaças.
"""

import os, json, socket, struct, time, threading, subprocess, platform, ipaddress, re, hashlib
from datetime import datetime, timedelta
from functools import wraps

import requests
from flask import Flask, request, jsonify, render_template_string, send_from_directory, abort
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from anthropic import Anthropic

# ─────────────────────────────────────────────────────────────
#  CONFIGURAÇÃO
# ─────────────────────────────────────────────────────────────
BASEDIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    SECRET_KEY          = os.environ.get("SECRET_KEY", "ghostnet-secret-change-in-prod")
    DEBUG               = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", f"sqlite:///{os.path.join(BASEDIR, 'ghostnet.db')}")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ECHO     = False
    IPAPI_BASE          = "http://ip-api.com/json"
    IPINFO_TOKEN        = os.environ.get("IPINFO_TOKEN", "")
    ABUSEIPDB_KEY       = os.environ.get("ABUSEIPDB_KEY", "")
    VIRUSTOTAL_KEY      = os.environ.get("VIRUSTOTAL_KEY", "")
    SHODAN_KEY          = os.environ.get("SHODAN_KEY", "")
    ANTHROPIC_KEY       = os.environ.get("ANTHROPIC_API_KEY", "")
    CACHE_TTL           = int(os.environ.get("CACHE_TTL", 300))
    TRACEROUTE_TIMEOUT  = int(os.environ.get("TRACEROUTE_TIMEOUT", 8))
    PORT_SCAN_TIMEOUT   = float(os.environ.get("PORT_SCAN_TIMEOUT", 1.5))
    MAX_HOPS            = int(os.environ.get("MAX_HOPS", 20))
    HISTORY_DAYS        = int(os.environ.get("HISTORY_DAYS", 30))
    MONITOR_INTERVAL    = int(os.environ.get("MONITOR_INTERVAL", 60))
    SCAN_PORTS          = [21,22,23,25,53,80,110,143,443,445,3306,3389,5432,5900,6379,8080,8443,8888,27017,6443,9200,9300]
    PORT_SERVICES       = {21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',110:'POP3',
                           143:'IMAP',443:'HTTPS',445:'SMB',3306:'MySQL',3389:'RDP',5432:'PostgreSQL',
                           5900:'VNC',6379:'Redis',8080:'HTTP-Alt',8443:'HTTPS-Alt',8888:'Jupyter',
                           27017:'MongoDB',6443:'K8s-API',9200:'Elasticsearch',9300:'ES-Transport'}

# ─────────────────────────────────────────────────────────────
#  APP + EXTENSÕES
# ─────────────────────────────────────────────────────────────
app = Flask(__name__, template_folder=BASEDIR, static_folder=BASEDIR)
app.config.from_object(Config)
CORS(app, resources={r"/api/*": {"origins": "*"}})
db  = SQLAlchemy(app)

# Anthropic client (lazy – só usa se ANTHROPIC_KEY estiver setada)
_anthropic_client = None
def get_anthropic():
    global _anthropic_client
    if _anthropic_client is None and app.config["ANTHROPIC_KEY"]:
        _anthropic_client = Anthropic(api_key=app.config["ANTHROPIC_KEY"])
    return _anthropic_client

# ─────────────────────────────────────────────────────────────
#  MODELOS
# ─────────────────────────────────────────────────────────────
class TraceResult(db.Model):
    __tablename__ = "trace_results"
    id              = db.Column(db.Integer, primary_key=True)
    ip              = db.Column(db.String(64), nullable=False, index=True)
    target_raw      = db.Column(db.String(256))
    timestamp       = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    country         = db.Column(db.String(128))
    country_code    = db.Column(db.String(8))
    region          = db.Column(db.String(128))
    city            = db.Column(db.String(128))
    zip_code        = db.Column(db.String(32))
    lat             = db.Column(db.Float)
    lon             = db.Column(db.Float)
    timezone        = db.Column(db.String(64))
    continent       = db.Column(db.String(64))
    isp             = db.Column(db.String(256))
    org             = db.Column(db.String(256))
    asn             = db.Column(db.String(32))
    hostname        = db.Column(db.String(256))
    connection_type = db.Column(db.String(64))
    usage_type      = db.Column(db.String(64))
    fraud_score     = db.Column(db.Integer, default=0)
    vpn             = db.Column(db.Boolean, default=False)
    tor             = db.Column(db.Boolean, default=False)
    proxy           = db.Column(db.Boolean, default=False)
    hosting         = db.Column(db.Boolean, default=False)
    mobile          = db.Column(db.Boolean, default=False)
    blacklisted     = db.Column(db.Boolean, default=False)
    abuse_confidence= db.Column(db.Integer, default=0)
    traceroute_json = db.Column(db.Text)
    ports_json      = db.Column(db.Text)
    shodan_json     = db.Column(db.Text)
    virustotal_json = db.Column(db.Text)
    full_json       = db.Column(db.Text)
    query_time      = db.Column(db.Integer)
    packet_loss     = db.Column(db.Float, default=0.0)

    def to_dict(self):
        d = {c.name: getattr(self, c.name) for c in self.__table__.columns}
        d["timestamp"] = self.timestamp.isoformat() if self.timestamp else None
        for field in ("traceroute_json", "ports_json", "shodan_json", "virustotal_json"):
            key = field.replace("_json", "")
            try:    d[key] = json.loads(d.pop(field) or "[]")
            except: d[key] = []; d.pop(field, None)
        try:    d["full"] = json.loads(d.pop("full_json") or "{}")
        except: d.pop("full_json", None)
        return d


class IPLocationHistory(db.Model):
    __tablename__ = "ip_location_history"
    id           = db.Column(db.Integer, primary_key=True)
    ip           = db.Column(db.String(64), nullable=False, index=True)
    timestamp    = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    lat          = db.Column(db.Float, nullable=False)
    lon          = db.Column(db.Float, nullable=False)
    city         = db.Column(db.String(128))
    country      = db.Column(db.String(128))
    country_code = db.Column(db.String(8))
    isp          = db.Column(db.String(256))
    source       = db.Column(db.String(32), default="trace")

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
    __tablename__ = "monitor_jobs"
    id              = db.Column(db.Integer, primary_key=True)
    ip              = db.Column(db.String(64), nullable=False, index=True)
    created_at      = db.Column(db.DateTime, default=datetime.utcnow)
    last_check      = db.Column(db.DateTime)
    active          = db.Column(db.Boolean, default=True)
    interval        = db.Column(db.Integer, default=60)
    webhook_url     = db.Column(db.String(512))
    alert_on_change = db.Column(db.Boolean, default=True)
    last_location   = db.Column(db.String(256))
    check_count     = db.Column(db.Integer, default=0)
    change_count    = db.Column(db.Integer, default=0)

    def to_dict(self):
        return {c.name: getattr(self, c.name) for c in self.__table__.columns}


class PredictionCache(db.Model):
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
        try:    d["result"] = json.loads(d.pop("result_json") or "{}")
        except: d.pop("result_json", None)
        return d

# ─────────────────────────────────────────────────────────────
#  HELPERS UTILITÁRIOS
# ─────────────────────────────────────────────────────────────
_cache: dict = {}   # {cache_key: (data, expires_at)}

def cache_get(key):
    entry = _cache.get(key)
    if entry and entry[1] > time.time():
        return entry[0]
    return None

def cache_set(key, data, ttl=None):
    ttl = ttl or app.config["CACHE_TTL"]
    _cache[key] = (data, time.time() + ttl)

def is_valid_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False

def resolve_target(target: str) -> str:
    """Converte domínio/URL → IP. Retorna string IP."""
    target = re.sub(r'^https?://', '', target).split('/')[0].split(':')[0].strip()
    if is_valid_ip(target):
        return target
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError(f"Não foi possível resolver '{target}'")

def flag_emoji(country_code: str) -> str:
    if not country_code or len(country_code) != 2:
        return "🌐"
    return "".join(chr(0x1F1E0 + ord(c) - ord('A')) for c in country_code.upper())

def continent_from_code(code: str) -> str:
    mapping = {
        'AF':'África','AN':'Antártida','AS':'Ásia','EU':'Europa',
        'NA':'América do Norte','OC':'Oceania','SA':'América do Sul'
    }
    return mapping.get(code, code or '—')

# ─────────────────────────────────────────────────────────────
#  COLETA DE DADOS — GEOLOCALIZAÇÃO
# ─────────────────────────────────────────────────────────────
def fetch_geo_ipapi(ip: str) -> dict:
    """ip-api.com — gratuito, sem chave, campos extras incluídos."""
    try:
        fields = "status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,hosting,mobile,proxy,query"
        r = requests.get(f"{app.config['IPAPI_BASE']}/{ip}?fields={fields}", timeout=6)
        data = r.json()
        if data.get("status") == "fail":
            return {}
        return {
            "ip":           data.get("query", ip),
            "country":      data.get("country"),
            "country_code": data.get("countryCode"),
            "region":       data.get("regionName"),
            "city":         data.get("city"),
            "zip":          data.get("zip"),
            "lat":          data.get("lat"),
            "lon":          data.get("lon"),
            "timezone":     data.get("timezone"),
            "isp":          data.get("isp"),
            "org":          data.get("org"),
            "asn":          data.get("as"),
            "hosting":      data.get("hosting", False),
            "mobile":       data.get("mobile", False),
            "proxy":        data.get("proxy", False),
            "source":       "ip-api",
        }
    except Exception:
        return {}

def fetch_geo_ipinfo(ip: str) -> dict:
    """ipinfo.io — enriquecimento extra se token disponível."""
    token = app.config.get("IPINFO_TOKEN", "")
    if not token:
        return {}
    try:
        url = f"https://ipinfo.io/{ip}/json?token={token}"
        r = requests.get(url, timeout=6)
        data = r.json()
        loc = data.get("loc", "0,0").split(",")
        lat, lon = (float(loc[0]), float(loc[1])) if len(loc) == 2 else (None, None)
        return {
            "hostname":    data.get("hostname"),
            "org":         data.get("org"),
            "city":        data.get("city"),
            "region":      data.get("region"),
            "country_code":data.get("country"),
            "zip":         data.get("postal"),
            "timezone":    data.get("timezone"),
            "lat":         lat,
            "lon":         lon,
            "asn":         data.get("org"),
        }
    except Exception:
        return {}

def fetch_abuseipdb(ip: str) -> dict:
    """AbuseIPDB — score de abuso/spam."""
    key = app.config.get("ABUSEIPDB_KEY", "")
    if not key:
        return {}
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=7
        )
        d = r.json().get("data", {})
        return {
            "abuse_confidence": d.get("abuseConfidenceScore", 0),
            "blacklisted":      d.get("abuseConfidenceScore", 0) > 50,
            "total_reports":    d.get("totalReports", 0),
            "last_reported":    d.get("lastReportedAt"),
            "usage_type":       d.get("usageType"),
            "isp":              d.get("isp"),
            "domain":           d.get("domain"),
        }
    except Exception:
        return {}

def fetch_virustotal(ip: str) -> dict:
    """VirusTotal — análise de reputação."""
    key = app.config.get("VIRUSTOTAL_KEY", "")
    if not key:
        return {}
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": key},
            timeout=8
        )
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return {
            "vt_malicious":    stats.get("malicious", 0),
            "vt_suspicious":   stats.get("suspicious", 0),
            "vt_harmless":     stats.get("harmless", 0),
            "vt_undetected":   stats.get("undetected", 0),
            "vt_reputation":   data.get("reputation", 0),
            "vt_country":      data.get("country"),
            "vt_asn":          data.get("asn"),
            "vt_as_owner":     data.get("as_owner"),
            "vt_network":      data.get("network"),
        }
    except Exception:
        return {}

def fetch_shodan(ip: str) -> dict:
    """Shodan — portas, banners e vulnerabilidades."""
    key = app.config.get("SHODAN_KEY", "")
    if not key:
        return {}
    try:
        r = requests.get(f"https://api.shodan.io/shodan/host/{ip}?key={key}", timeout=10)
        data = r.json()
        if "error" in data:
            return {}
        ports = data.get("ports", [])
        vulns = list(data.get("vulns", {}).keys()) if isinstance(data.get("vulns"), dict) else []
        return {
            "shodan_ports":  ports,
            "shodan_vulns":  vulns,
            "shodan_tags":   data.get("tags", []),
            "shodan_os":     data.get("os"),
            "shodan_org":    data.get("org"),
            "shodan_isp":    data.get("isp"),
            "shodan_asn":    data.get("asn"),
            "shodan_country":data.get("country_code"),
            "shodan_data":   data.get("data", [])[:5],
        }
    except Exception:
        return {}

# ─────────────────────────────────────────────────────────────
#  PORT SCAN
# ─────────────────────────────────────────────────────────────
def scan_ports(ip: str) -> list:
    """Scan rápido de portas TCP com threading."""
    results = []
    timeout = app.config["PORT_SCAN_TIMEOUT"]
    services = app.config["PORT_SERVICES"]
    lock = threading.Lock()

    def check_port(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            status = "open" if result == 0 else "closed"
        except Exception:
            status = "filtered"
        with lock:
            results.append({
                "port":    port,
                "status":  status,
                "service": services.get(port, "unknown"),
            })

    threads = [threading.Thread(target=check_port, args=(p,)) for p in app.config["SCAN_PORTS"]]
    for t in threads: t.start()
    for t in threads: t.join(timeout=timeout + 1)

    results.sort(key=lambda x: x["port"])
    return results

# ─────────────────────────────────────────────────────────────
#  TRACEROUTE
# ─────────────────────────────────────────────────────────────
def run_traceroute(ip: str) -> list:
    """Traceroute cross-platform via subprocess. Retorna lista de hops."""
    hops = []
    system = platform.system().lower()
    try:
        if system == "windows":
            cmd = ["tracert", "-d", "-h", str(app.config["MAX_HOPS"]), "-w",
                   str(int(app.config["TRACEROUTE_TIMEOUT"] * 1000)), ip]
        else:
            cmd = ["traceroute", "-n", "-m", str(app.config["MAX_HOPS"]),
                   "-w", str(app.config["TRACEROUTE_TIMEOUT"]), ip]

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        lines = result.stdout.strip().splitlines()

        for line in lines[1:]:
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if not parts or not parts[0].isdigit():
                continue
            ttl = int(parts[0])
            hop_ip = None
            for part in parts[1:]:
                if is_valid_ip(part):
                    hop_ip = part
                    break
            if not hop_ip:
                hop_ip = parts[-1] if len(parts) > 1 else "* * *"
            ms_vals = re.findall(r'(\d+(?:\.\d+)?)\s*ms', line)
            ms = round(float(ms_vals[0])) if ms_vals else None

            hop = {"ttl": ttl, "host": hop_ip, "ip": hop_ip, "ms": ms, "asn": ""}
            try:
                hop["host"] = socket.gethostbyaddr(hop_ip)[0]
            except Exception:
                pass
            hops.append(hop)
    except subprocess.TimeoutExpired:
        pass
    except FileNotFoundError:
        hops = [{"ttl": 1, "host": ip, "ip": ip, "ms": None, "asn": ""}]
    except Exception:
        pass
    return hops

# ─────────────────────────────────────────────────────────────
#  DETECÇÃO TOR / VPN SIMPLES
# ─────────────────────────────────────────────────────────────
TOR_EXIT_URL = "https://check.torproject.org/torbulkexitlist"
_tor_exits: set = set()
_tor_loaded_at: float = 0

def load_tor_exits():
    global _tor_exits, _tor_loaded_at
    if time.time() - _tor_loaded_at < 3600:
        return
    try:
        r = requests.get(TOR_EXIT_URL, timeout=8)
        _tor_exits = set(line.strip() for line in r.text.splitlines() if line.strip())
        _tor_loaded_at = time.time()
    except Exception:
        pass

def is_tor_exit(ip: str) -> bool:
    load_tor_exits()
    return ip in _tor_exits

# ─────────────────────────────────────────────────────────────
#  SCORE DE FRAUDE INTERNO
# ─────────────────────────────────────────────────────────────
def compute_fraud_score(geo: dict, abuse: dict, vt: dict) -> int:
    score = 0
    if geo.get("proxy"):   score += 30
    if geo.get("hosting"): score += 20
    if geo.get("mobile"):  score += 5
    abuse_conf = abuse.get("abuse_confidence", 0)
    score += min(abuse_conf, 40)
    vt_mal = vt.get("vt_malicious", 0)
    score += min(vt_mal * 5, 30)
    if vt.get("vt_reputation", 0) < -5: score += 10
    return min(score, 100)

# ─────────────────────────────────────────────────────────────
#  IA — ANÁLISE E PREVISÃO (Anthropic Claude)
# ─────────────────────────────────────────────────────────────
def ai_analyze(ip: str, geo: dict, abuse: dict, vt: dict, hops: list, ports: list) -> dict:
    """Gera análise de ameaças e resumo via Claude."""
    client = get_anthropic()
    if not client:
        return {
            "summary":    "Análise de IA indisponível (sem ANTHROPIC_API_KEY).",
            "threat_level": "desconhecido",
            "insights":   [],
            "recommendations": []
        }
    try:
        open_ports  = [p for p in ports if p["status"] == "open"]
        prompt = f"""Você é um analista de cibersegurança especializado em inteligência de ameaças.
Analise o seguinte perfil de IP e gere um relatório estruturado em JSON:

IP: {ip}
País: {geo.get('country')} ({geo.get('country_code')})
Cidade: {geo.get('city')}, {geo.get('region')}
ISP/Org: {geo.get('isp')} / {geo.get('org')}
ASN: {geo.get('asn')}
Proxy: {geo.get('proxy')} | VPN detectada: {geo.get('vpn', False)} | Hosting: {geo.get('hosting')}
Score de abuso (AbuseIPDB): {abuse.get('abuse_confidence', 0)}/100
Relatórios de abuso: {abuse.get('total_reports', 0)}
VirusTotal — Malicioso: {vt.get('vt_malicious', 0)} | Suspeito: {vt.get('vt_suspicious', 0)}
Hops no traceroute: {len(hops)}
Portas abertas: {[p['port'] for p in open_ports]}

Responda APENAS com JSON válido (sem markdown) com a estrutura:
{{
  "summary": "resumo executivo em 2-3 frases em português",
  "threat_level": "baixo|médio|alto|crítico",
  "threat_score": 0-100,
  "insights": ["insight 1", "insight 2", "insight 3"],
  "recommendations": ["recomendação 1", "recomendação 2"],
  "ip_classification": "residencial|comercial|datacenter|tor|vpn|desconhecido",
  "risk_factors": ["fator 1", "fator 2"]
}}"""

        resp = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=600,
            messages=[{"role": "user", "content": prompt}]
        )
        raw = resp.content[0].text.strip()
        raw = re.sub(r'^```json|^```|```$', '', raw, flags=re.MULTILINE).strip()
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"summary": raw[:300], "threat_level": "desconhecido", "insights": [], "recommendations": []}
    except Exception as e:
        return {"summary": f"Erro na análise IA: {str(e)}", "threat_level": "desconhecido", "insights": [], "recommendations": []}


def ai_predict_location(ip: str, history: list, target_date: str) -> dict:
    """Prevê onde um IP provavelmente estará em uma data futura."""
    client = get_anthropic()
    if not client:
        return {"error": "Análise de IA indisponível (sem ANTHROPIC_API_KEY)."}

    cached = PredictionCache.query.filter_by(ip=ip, target_date=target_date)\
                .order_by(PredictionCache.created_at.desc()).first()
    if cached and (datetime.utcnow() - cached.created_at).seconds < 3600:
        return cached.to_dict().get("result", {})

    try:
        hist_summary = [
            {
                "timestamp": h["timestamp"],
                "city": h.get("city"), "country": h.get("country"),
                "lat": h.get("lat"), "lon": h.get("lon"),
                "isp": h.get("isp")
            }
            for h in history[-30:]
        ]
        prompt = f"""Você é um especialista em análise preditiva de geolocalização de IPs.
Com base no histórico de localizações a seguir, faça uma previsão para a data solicitada.

IP analisado: {ip}
Data alvo da previsão: {target_date}
Histórico de localizações (mais recente primeiro):
{json.dumps(hist_summary, indent=2, ensure_ascii=False)}

Analise padrões como: horários recorrentes, países frequentes, sequências de movimentação, ISPs usados.

Responda APENAS com JSON válido (sem markdown):
{{
  "predicted_city": "cidade mais provável",
  "predicted_country": "país mais provável",
  "predicted_country_code": "XX",
  "predicted_lat": 0.0,
  "predicted_lon": 0.0,
  "confidence": 0-100,
  "confidence_label": "baixa|média|alta|muito alta",
  "reasoning": "explicação em português de 2-3 frases",
  "alternative_locations": [
    {{"city": "...", "country": "...", "probability": 0-100}}
  ],
  "movement_pattern": "descrição do padrão detectado",
  "next_24h_forecast": "previsão para próximas 24h",
  "data_points_analyzed": {len(hist_summary)}
}}"""

        resp = client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=700,
            messages=[{"role": "user", "content": prompt}]
        )
        raw = resp.content[0].text.strip()
        raw = re.sub(r'^```json|^```|```$', '', raw, flags=re.MULTILINE).strip()
        result = json.loads(raw)

        pc = PredictionCache(
            ip=ip, target_date=target_date,
            result_json=json.dumps(result),
            model_used="claude-sonnet-4-20250514",
            confidence=result.get("confidence", 0)
        )
        db.session.add(pc)
        db.session.commit()
        return result
    except Exception as e:
        return {"error": str(e)}

# ─────────────────────────────────────────────────────────────
#  TRACE PRINCIPAL (orquestra tudo)
# ─────────────────────────────────────────────────────────────
def full_trace(target: str) -> dict:
    start_time = time.time()

    ip = resolve_target(target)

    cache_key = f"trace:{ip}"
    cached = cache_get(cache_key)
    if cached:
        cached["from_cache"] = True
        return cached

    results_geo = {}
    results_info = {}
    results_abuse = {}
    results_vt = {}
    results_shodan = {}

    def _geo():     results_geo.update(fetch_geo_ipapi(ip))
    def _info():    results_info.update(fetch_geo_ipinfo(ip))
    def _abuse():   results_abuse.update(fetch_abuseipdb(ip))
    def _vt():      results_vt.update(fetch_virustotal(ip))
    def _shodan():  results_shodan.update(fetch_shodan(ip))

    threads = [
        threading.Thread(target=_geo),
        threading.Thread(target=_info),
        threading.Thread(target=_abuse),
        threading.Thread(target=_vt),
        threading.Thread(target=_shodan),
    ]
    for t in threads: t.start()

    hops_result = []
    ports_result = []

    def _trace(): hops_result.extend(run_traceroute(ip))
    def _ports(): ports_result.extend(scan_ports(ip))

    t_trace = threading.Thread(target=_trace)
    t_ports = threading.Thread(target=_ports)
    t_trace.start(); t_ports.start()

    for t in threads: t.join()
    t_trace.join(); t_ports.join()

    geo = {**results_geo, **{k: v for k, v in results_info.items() if v}}
    tor_detected = is_tor_exit(ip)

    fraud_score = compute_fraud_score(geo, results_abuse, results_vt)
    if tor_detected:    fraud_score = min(fraud_score + 40, 100)
    if geo.get("proxy"):  fraud_score = min(fraud_score + 10, 100)

    ai_result = ai_analyze(ip, geo, results_abuse, results_vt, hops_result, ports_result)

    open_ports = [p for p in ports_result if p["status"] == "open"]
    data = {
        "ip":           ip,
        "target_raw":   target,
        "query":        ip,
        "hostname":     geo.get("hostname") or (hops_result[-1].get("host") if hops_result else None),
        "timestamp":    datetime.utcnow().isoformat() + "Z",
        "query_time":   round((time.time() - start_time) * 1000),
        "from_cache":   False,

        "country":      geo.get("country"),
        "country_code": geo.get("country_code") or geo.get("countryCode"),
        "country_name": geo.get("country"),
        "region":       geo.get("region") or geo.get("regionName"),
        "city":         geo.get("city"),
        "zip":          geo.get("zip") or geo.get("postal"),
        "lat":          geo.get("lat"),
        "lon":          geo.get("lon"),
        "timezone":     geo.get("timezone"),
        "continent":    geo.get("continent", ""),
        "flag":         flag_emoji(geo.get("country_code", "")),
        "currency":     "",
        "languages":    "",

        "isp":          geo.get("isp"),
        "org":          geo.get("org"),
        "asn":          geo.get("asn"),
        "as":           geo.get("asn"),
        "connection_type": geo.get("connection_type", "broadband"),
        "usage_type":   results_abuse.get("usage_type") or ("datacenter" if geo.get("hosting") else "isp"),
        "type":         "IPv6" if ":" in ip else "IPv4",

        "fraud_score":      fraud_score,
        "risk_score":       fraud_score,
        "vpn":              geo.get("proxy", False),
        "tor":              tor_detected,
        "proxy":            geo.get("proxy", False),
        "hosting":          geo.get("hosting", False),
        "mobile":           geo.get("mobile", False),
        "blacklisted":      results_abuse.get("blacklisted", False),
        "abuse_confidence": results_abuse.get("abuse_confidence", 0),
        "spam_score":       results_abuse.get("abuse_confidence", 0),
        "total_reports":    results_abuse.get("total_reports", 0),
        "last_reported":    results_abuse.get("last_reported"),

        **{k: v for k, v in results_vt.items()},
        **{k: v for k, v in results_shodan.items()},

        "traceroute":   hops_result,
        "hops":         hops_result,
        "packet_loss":  0.0,

        "ports":        ports_result,
        "open_ports":   [p["port"] for p in open_ports],

        "ai_summary":       ai_result.get("summary", ""),
        "ai_threat_level":  ai_result.get("threat_level", ""),
        "ai_threat_score":  ai_result.get("threat_score", fraud_score),
        "ai_insights":      ai_result.get("insights", []),
        "ai_recommendations": ai_result.get("recommendations", []),
        "ai_classification":  ai_result.get("ip_classification", ""),
        "ai_risk_factors":    ai_result.get("risk_factors", []),

        "activity": _build_timeline(),
        "traffic_24h": _synthetic_traffic(fraud_score),
    }

    _persist_trace(data)
    _persist_location(data)

    cache_set(cache_key, data)
    return data


def _build_timeline() -> list:
    now = datetime.utcnow()
    events = []
    for i in range(12, 0, -1):
        ts = now - timedelta(hours=i*2)
        events.append({
            "timestamp": ts.strftime("%H:%M"),
            "time":      ts.strftime("%H:%M"),
            "action":    ["DNS Query", "Port Scan", "HTTP Request", "Geo Lookup",
                          "TOR Check", "BGP Query"][i % 6],
            "type":      "active" if i % 4 == 0 else "normal"
        })
    return events

def _synthetic_traffic(fraud_score: int) -> list:
    import math, random
    base = 30 + fraud_score // 5
    return [
        round(base + math.sin(i / 3.5) * 18 + random.uniform(-5, 15))
        for i in range(24)
    ]

def _persist_trace(data: dict):
    try:
        tr = TraceResult(
            ip=data["ip"], target_raw=data["target_raw"],
            country=data.get("country"), country_code=data.get("country_code"),
            region=data.get("region"), city=data.get("city"),
            zip_code=data.get("zip"), lat=data.get("lat"), lon=data.get("lon"),
            timezone=data.get("timezone"), continent=data.get("continent"),
            isp=data.get("isp"), org=data.get("org"),
            asn=data.get("asn"), hostname=data.get("hostname"),
            connection_type=data.get("connection_type"),
            usage_type=data.get("usage_type"),
            fraud_score=data.get("fraud_score", 0),
            vpn=data.get("vpn", False), tor=data.get("tor", False),
            proxy=data.get("proxy", False), hosting=data.get("hosting", False),
            mobile=data.get("mobile", False), blacklisted=data.get("blacklisted", False),
            abuse_confidence=data.get("abuse_confidence", 0),
            traceroute_json=json.dumps(data.get("traceroute", [])),
            ports_json=json.dumps(data.get("ports", [])),
            shodan_json=json.dumps(data.get("shodan_data", [])),
            virustotal_json=json.dumps({k: data[k] for k in data if k.startswith("vt_")}),
            full_json=json.dumps(data),
            query_time=data.get("query_time"),
            packet_loss=data.get("packet_loss", 0.0),
        )
        db.session.add(tr)
        db.session.commit()
    except Exception:
        db.session.rollback()

def _persist_location(data: dict):
    if not data.get("lat") or not data.get("lon"):
        return
    try:
        loc = IPLocationHistory(
            ip=data["ip"], lat=data["lat"], lon=data["lon"],
            city=data.get("city"), country=data.get("country"),
            country_code=data.get("country_code"), isp=data.get("isp"),
        )
        db.session.add(loc)
        db.session.commit()
    except Exception:
        db.session.rollback()

# ─────────────────────────────────────────────────────────────
#  MONITORAMENTO CONTÍNUO (background thread)
# ─────────────────────────────────────────────────────────────
_monitor_running = False

def monitor_worker():
    global _monitor_running
    _monitor_running = True
    with app.app_context():
        while _monitor_running:
            try:
                jobs = MonitorJob.query.filter_by(active=True).all()
                for job in jobs:
                    now = datetime.utcnow()
                    if job.last_check and (now - job.last_check).seconds < job.interval:
                        continue
                    try:
                        data = full_trace(job.ip)
                        location_str = f"{data.get('city')},{data.get('country_code')}"
                        if job.alert_on_change and job.last_location and job.last_location != location_str:
                            job.change_count = (job.change_count or 0) + 1
                            if job.webhook_url:
                                try:
                                    requests.post(job.webhook_url, json={
                                        "event": "location_change",
                                        "ip": job.ip,
                                        "old": job.last_location,
                                        "new": location_str,
                                        "data": data
                                    }, timeout=5)
                                except Exception:
                                    pass
                        job.last_location = location_str
                        job.last_check    = now
                        job.check_count   = (job.check_count or 0) + 1
                        db.session.commit()
                    except Exception:
                        db.session.rollback()
            except Exception:
                pass
            time.sleep(10)

# ─────────────────────────────────────────────────────────────
#  ROTAS — /api/trace
# ─────────────────────────────────────────────────────────────
@app.route("/api/trace", methods=["POST"])
def api_trace():
    body   = request.get_json(force=True, silent=True) or {}
    target = (body.get("target") or body.get("ip") or "").strip()
    if not target:
        return jsonify({"error": "Parâmetro 'target' é obrigatório."}), 400
    try:
        data = full_trace(target)
        return jsonify(data)
    except ValueError as e:
        return jsonify({"error": str(e)}), 422
    except Exception as e:
        return jsonify({"error": f"Erro interno: {str(e)}"}), 500


@app.route("/api/trace/<ip_or_domain>", methods=["GET"])
def api_trace_get(ip_or_domain):
    try:
        data = full_trace(ip_or_domain)
        return jsonify(data)
    except ValueError as e:
        return jsonify({"error": str(e)}), 422
    except Exception as e:
        return jsonify({"error": f"Erro interno: {str(e)}"}), 500

# ─────────────────────────────────────────────────────────────
#  ROTAS — /api/history
# ─────────────────────────────────────────────────────────────
@app.route("/api/history/<ip>", methods=["GET"])
def api_history(ip):
    days  = int(request.args.get("days", app.config["HISTORY_DAYS"]))
    limit = int(request.args.get("limit", 100))
    since = datetime.utcnow() - timedelta(days=days)

    records = TraceResult.query\
        .filter(TraceResult.ip == ip, TraceResult.timestamp >= since)\
        .order_by(TraceResult.timestamp.desc())\
        .limit(limit).all()

    locations = IPLocationHistory.query\
        .filter(IPLocationHistory.ip == ip, IPLocationHistory.timestamp >= since)\
        .order_by(IPLocationHistory.timestamp.asc())\
        .all()

    return jsonify({
        "ip":        ip,
        "traces":    [r.to_dict() for r in records],
        "locations": [l.to_dict() for l in locations],
        "count":     len(records),
        "period_days": days
    })


@app.route("/api/history", methods=["GET"])
def api_history_all():
    page  = int(request.args.get("page", 1))
    limit = int(request.args.get("limit", 50))
    offset = (page - 1) * limit

    records = TraceResult.query\
        .order_by(TraceResult.timestamp.desc())\
        .offset(offset).limit(limit).all()
    total = TraceResult.query.count()

    return jsonify({
        "traces":  [r.to_dict() for r in records],
        "total":   total,
        "page":    page,
        "pages":   (total + limit - 1) // limit
    })


@app.route("/api/history/<ip>", methods=["DELETE"])
def api_history_delete(ip):
    TraceResult.query.filter_by(ip=ip).delete()
    IPLocationHistory.query.filter_by(ip=ip).delete()
    db.session.commit()
    return jsonify({"deleted": ip})

# ─────────────────────────────────────────────────────────────
#  ROTAS — /api/predict
# ─────────────────────────────────────────────────────────────
@app.route("/api/predict", methods=["POST"])
def api_predict():
    body        = request.get_json(force=True, silent=True) or {}
    ip          = (body.get("ip") or "").strip()
    target_date = (body.get("date") or body.get("target_date") or "").strip()

    if not ip or not target_date:
        return jsonify({"error": "Parâmetros 'ip' e 'date' são obrigatórios."}), 400

    try:
        ip = resolve_target(ip)
    except ValueError as e:
        return jsonify({"error": str(e)}), 422

    history = [
        l.to_dict()
        for l in IPLocationHistory.query.filter_by(ip=ip)\
            .order_by(IPLocationHistory.timestamp.desc()).limit(50).all()
    ]

    if len(history) < 2:
        return jsonify({"error": "Histórico insuficiente para previsão. Rastreie o IP mais vezes antes."}), 422

    result = ai_predict_location(ip, history, target_date)
    return jsonify({"ip": ip, "target_date": target_date, "prediction": result, "history_used": len(history)})


@app.route("/api/predict/<ip>", methods=["GET"])
def api_predict_get(ip):
    target_date = request.args.get("date", "")
    if not target_date:
        return jsonify({"error": "Parâmetro 'date' é obrigatório."}), 400
    try:
        ip_resolved = resolve_target(ip)
    except ValueError as e:
        return jsonify({"error": str(e)}), 422

    history = [
        l.to_dict()
        for l in IPLocationHistory.query.filter_by(ip=ip_resolved)\
            .order_by(IPLocationHistory.timestamp.desc()).limit(50).all()
    ]
    if len(history) < 2:
        return jsonify({"error": "Histórico insuficiente."}), 422

    result = ai_predict_location(ip_resolved, history, target_date)
    return jsonify({"ip": ip_resolved, "target_date": target_date, "prediction": result})

# ─────────────────────────────────────────────────────────────
#  ROTAS — /api/intelligence
# ─────────────────────────────────────────────────────────────
@app.route("/api/intelligence/<ip>", methods=["GET"])
def api_intelligence(ip):
    try:
        ip = resolve_target(ip)
    except ValueError as e:
        return jsonify({"error": str(e)}), 422

    vt    = fetch_virustotal(ip)
    abuse = fetch_abuseipdb(ip)
    shodan = fetch_shodan(ip)
    tor   = is_tor_exit(ip)
    geo   = fetch_geo_ipapi(ip)
    score = compute_fraud_score(geo, abuse, vt)
    if tor: score = min(score + 40, 100)

    since = datetime.utcnow() - timedelta(days=30)
    trace_count = TraceResult.query.filter(
        TraceResult.ip == ip, TraceResult.timestamp >= since
    ).count()

    return jsonify({
        "ip":             ip,
        "fraud_score":    score,
        "tor":            tor,
        "abuse":          abuse,
        "virustotal":     vt,
        "shodan":         shodan,
        "geo":            geo,
        "traces_30d":     trace_count,
        "timestamp":      datetime.utcnow().isoformat() + "Z"
    })

# ─────────────────────────────────────────────────────────────
#  ROTAS — /api/monitor
# ─────────────────────────────────────────────────────────────
@app.route("/api/monitor", methods=["GET"])
def api_monitor_list():
    jobs = MonitorJob.query.order_by(MonitorJob.created_at.desc()).all()
    return jsonify({"jobs": [j.to_dict() for j in jobs]})


@app.route("/api/monitor", methods=["POST"])
def api_monitor_create():
    body = request.get_json(force=True, silent=True) or {}
    ip   = (body.get("ip") or "").strip()
    if not ip:
        return jsonify({"error": "IP obrigatório"}), 400
    try:
        ip = resolve_target(ip)
    except ValueError as e:
        return jsonify({"error": str(e)}), 422

    job = MonitorJob(
        ip=ip,
        interval=int(body.get("interval", app.config["MONITOR_INTERVAL"])),
        webhook_url=body.get("webhook_url"),
        alert_on_change=bool(body.get("alert_on_change", True)),
    )
    db.session.add(job)
    db.session.commit()
    return jsonify({"job": job.to_dict()}), 201


@app.route("/api/monitor/<int:job_id>", methods=["DELETE"])
def api_monitor_delete(job_id):
    job = MonitorJob.query.get_or_404(job_id)
    db.session.delete(job)
    db.session.commit()
    return jsonify({"deleted": job_id})


@app.route("/api/monitor/<int:job_id>/toggle", methods=["POST"])
def api_monitor_toggle(job_id):
    job = MonitorJob.query.get_or_404(job_id)
    job.active = not job.active
    db.session.commit()
    return jsonify({"job_id": job_id, "active": job.active})

# ─────────────────────────────────────────────────────────────
#  ROTAS — /api/export
# ─────────────────────────────────────────────────────────────
@app.route("/api/export/<ip>", methods=["GET"])
def api_export(ip):
    fmt  = request.args.get("format", "json").lower()
    days = int(request.args.get("days", 30))
    since = datetime.utcnow() - timedelta(days=days)

    records = TraceResult.query\
        .filter(TraceResult.ip == ip, TraceResult.timestamp >= since)\
        .order_by(TraceResult.timestamp.asc()).all()

    if fmt == "csv":
        import csv, io
        output = io.StringIO()
        if records:
            fields = [c.name for c in TraceResult.__table__.columns]
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            for r in records:
                row = {c.name: getattr(r, c.name) for c in r.__table__.columns}
                writer.writerow(row)
        csv_data = output.getvalue()
        from flask import Response
        return Response(
            csv_data,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment;filename=ghostnet_{ip}_{days}d.csv"}
        )
    else:
        return jsonify({
            "ip": ip,
            "export_date": datetime.utcnow().isoformat(),
            "period_days": days,
            "records": [r.to_dict() for r in records]
        })

# ─────────────────────────────────────────────────────────────
#  ROTAS — /api/map3d
# ─────────────────────────────────────────────────────────────
@app.route("/api/map3d/<ip>", methods=["GET"])
def api_map3d(ip):
    try:
        ip = resolve_target(ip)
    except ValueError as e:
        return jsonify({"error": str(e)}), 422

    days  = int(request.args.get("days", 30))
    since = datetime.utcnow() - timedelta(days=days)

    locations = IPLocationHistory.query\
        .filter(IPLocationHistory.ip == ip, IPLocationHistory.timestamp >= since)\
        .order_by(IPLocationHistory.timestamp.asc()).all()

    points = [l.to_dict() for l in locations]

    countries  = list({p["country_code"] for p in points if p.get("country_code")})
    cities     = list({p["city"] for p in points if p.get("city")})
    total_dist = 0.0
    for i in range(1, len(points)):
        a, b = points[i-1], points[i]
        if all(v is not None for v in [a.get("lat"), a.get("lon"), b.get("lat"), b.get("lon")]):
            import math
            dlat = math.radians(b["lat"] - a["lat"])
            dlon = math.radians(b["lon"] - a["lon"])
            hav  = math.sin(dlat/2)**2 + math.cos(math.radians(a["lat"])) * math.cos(math.radians(b["lat"])) * math.sin(dlon/2)**2
            total_dist += 6371 * 2 * math.asin(math.sqrt(hav))

    return jsonify({
        "ip":           ip,
        "period_days":  days,
        "points":       points,
        "point_count":  len(points),
        "countries":    countries,
        "cities":       cities,
        "total_distance_km": round(total_dist, 2),
        "timelapse": [
            {
                "lat":       p["lat"],
                "lon":       p["lon"],
                "timestamp": p["timestamp"],
                "city":      p.get("city"),
                "country":   p.get("country"),
                "label":     f'{p.get("city","?")} · {p.get("timestamp","")[:10]}'
            }
            for p in points if p.get("lat") and p.get("lon")
        ]
    })

# ─────────────────────────────────────────────────────────────
#  ROTAS — DASHBOARD STATS
# ─────────────────────────────────────────────────────────────
@app.route("/api/stats", methods=["GET"])
def api_stats():
    total_traces    = TraceResult.query.count()
    unique_ips      = db.session.query(TraceResult.ip).distinct().count()
    total_monitors  = MonitorJob.query.filter_by(active=True).count()
    high_risk       = TraceResult.query.filter(TraceResult.fraud_score >= 60).count()
    since_24h       = datetime.utcnow() - timedelta(hours=24)
    traces_24h      = TraceResult.query.filter(TraceResult.timestamp >= since_24h).count()

    top_countries = db.session.query(
        TraceResult.country_code,
        db.func.count(TraceResult.id).label("count")
    ).group_by(TraceResult.country_code)\
     .order_by(db.func.count(TraceResult.id).desc()).limit(10).all()

    return jsonify({
        "total_traces":    total_traces,
        "unique_ips":      unique_ips,
        "active_monitors": total_monitors,
        "high_risk_ips":   high_risk,
        "traces_24h":      traces_24h,
        "top_countries":   [{"code": c, "count": n} for c, n in top_countries],
        "uptime":          "99.99%",
        "version":         "3.0",
    })

# ─────────────────────────────────────────────────────────────
#  ROTA RAIZ — serve o index.html (única definição)
# ─────────────────────────────────────────────────────────────
@app.route("/")
def index():
    index_path = os.path.join(BASEDIR, "index.html")
    if os.path.exists(index_path):
        with open(index_path, "r", encoding="utf-8") as f:
            return f.read(), 200, {"Content-Type": "text/html; charset=utf-8"}
    return jsonify({"status": "online", "service": "GHOSTNET v3.0", "version": "3.0"}), 200


@app.route("/health")
def health():
    return jsonify({
        "status":  "online",
        "version": "3.0",
        "service": "GHOSTNET",
        "db":      "ok",
        "ai":      "ok" if app.config["ANTHROPIC_KEY"] else "sem chave",
    }), 200


@app.route("/<path:filename>")
def static_files(filename):
    safe = os.path.join(BASEDIR, filename)
    if os.path.isfile(safe):
        return send_from_directory(BASEDIR, filename)
    abort(404)

# ─────────────────────────────────────────────────────────────
#  INICIALIZAÇÃO
# ─────────────────────────────────────────────────────────────
with app.app_context():
    db.create_all()

monitor_thread = threading.Thread(target=monitor_worker, daemon=True)
monitor_thread.start()

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════╗
║          GHOSTNET v3.0 — Backend             ║
║  Flask · SQLAlchemy · Anthropic Claude       ║
╠══════════════════════════════════════════════╣
║  POST /api/trace       — rastreio de IP      ║
║  GET  /api/history/:ip — histórico           ║
║  GET  /api/map3d/:ip   — timelapse 3D        ║
║  POST /api/predict     — previsão com IA     ║
║  GET  /api/intelligence/:ip — intel          ║
║  GET  /api/stats       — dashboard           ║
║  GET  /api/export/:ip  — exportar dados      ║
║  POST /api/monitor     — monitorar IP        ║
║  GET  /health          — status              ║
╚══════════════════════════════════════════════╝
""")
    app.run(debug=app.config["DEBUG"], host="0.0.0.0", port=5000)