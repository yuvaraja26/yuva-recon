"""Recon modules registry."""

from zerorecon.modules.subdomains import SubdomainModule
from zerorecon.modules.livehosts import LiveHostModule
from zerorecon.modules.dns_intel import DnsIntelModule
from zerorecon.modules.asn import AsnModule
from zerorecon.modules.ports import PortModule
from zerorecon.modules.tech import TechModule
from zerorecon.modules.urls import UrlModule
from zerorecon.modules.params import ParamModule
from zerorecon.modules.javascript import JavaScriptModule
from zerorecon.modules.secrets import SecretModule
from zerorecon.modules.headers import HeaderModule
from zerorecon.modules.cloud import CloudModule
from zerorecon.modules.favicon import FaviconModule
from zerorecon.modules.takeover import TakeoverModule
from zerorecon.modules.admin import AdminModule
from zerorecon.modules.screenshots import ScreenshotModule
from zerorecon.modules.historical import HistoricalModule

# Ordered module registry — execution follows dependency order
MODULE_REGISTRY = {
    "subdomains": SubdomainModule,
    "live_hosts": LiveHostModule,
    "dns": DnsIntelModule,
    "asn": AsnModule,
    "ports": PortModule,
    "tech": TechModule,
    "urls": UrlModule,
    "params": ParamModule,
    "javascript": JavaScriptModule,
    "secrets": SecretModule,
    "headers": HeaderModule,
    "cloud": CloudModule,
    "favicon": FaviconModule,
    "takeover": TakeoverModule,
    "admin": AdminModule,
    "screenshots": ScreenshotModule,
    "historical": HistoricalModule,
}
