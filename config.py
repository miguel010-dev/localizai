"""
GHOSTNET — Configuração Central
"""

import os
from datetime import timedelta


class Config:
    # Flask
    SECRET_KEY = os.environ.get("SECRET_KEY", "ghostnet-secret-change-in-prod")
    DEBUG = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

    # Database — SQLite local (troque por PostgreSQL em produção)
    BASEDIR = os.path.abspath(os.path.dirname(__file__))
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(BASEDIR, 'ghostnet.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ECHO = False

    # ─── APIs externas ────────────────────────────────────────────
    # IP-API (free tier, sem chave)
    IPAPI_BASE = "http://ip-api.com/json"

    # IPInfo.io — obtenha em https://ipinfo.io/
    IPINFO_TOKEN = os.environ.get("IPINFO_TOKEN", "")

    # AbuseIPDB — obtenha em https://www.abuseipdb.com/
    ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "")

    # VirusTotal — obtenha em https://www.virustotal.com/
    VIRUSTOTAL_KEY = os.environ.get("VIRUSTOTAL_KEY", "")

    # Shodan — obtenha em https://www.shodan.io/
    SHODAN_KEY = os.environ.get("SHODAN_KEY", "")

    # Anthropic Claude (IA de previsão e análise)
    ANTHROPIC_KEY = os.environ.get("ANTHROPIC_API_KEY", "")

    # ─── Limites e cache ──────────────────────────────────────────
    CACHE_TTL = int(os.environ.get("CACHE_TTL", 300))          # segundos
    TRACEROUTE_TIMEOUT = int(os.environ.get("TRACEROUTE_TIMEOUT", 8))
    PORT_SCAN_TIMEOUT = float(os.environ.get("PORT_SCAN_TIMEOUT", 1.5))
    MAX_HOPS = int(os.environ.get("MAX_HOPS", 20))
    HISTORY_DAYS = int(os.environ.get("HISTORY_DAYS", 30))

    # Portas verificadas no scan rápido
    SCAN_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
        3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888,
        27017, 6443, 9200, 9300
    ]

    # Monitoramento contínuo
    MONITOR_INTERVAL = int(os.environ.get("MONITOR_INTERVAL", 60))   # segundos


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", Config.SQLALCHEMY_DATABASE_URI)