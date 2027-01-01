"""
Enhanced Reconnaissance Specialist for VulnForge.

Provides multi-strategy attack surface discovery:
- Endpoint discovery from crawl, JS analysis, API docs, technology patterns
- Parameter discovery and enrichment
- Technology fingerprinting from response headers/body
- Attack surface graph construction
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlsplit


class ReconSpecialist:
    """Enhanced recon with multi-strategy discovery and fingerprinting."""

    # Common API documentation paths
    API_DOC_PATHS = [
        "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
        "/openapi.json", "/openapi.yaml", "/api-docs", "/api/docs",
        "/api/swagger.json", "/api/v1/swagger.json", "/api/v2/swagger.json",
        "/v1/api-docs", "/v2/api-docs", "/api/openapi.json",
        "/.well-known/openapi.json", "/graphql", "/graphql/schema",
        "/api/graphql", "/graphql/sdl", "/docs", "/redoc", "/rapidoc",
    ]

    # Common admin and sensitive paths
    ADMIN_PATHS = [
        "/admin", "/admin/", "/administrator", "/administrator/", "/wp-admin",
        "/wp-admin/", "/drupal-admin", "/user/login", "/login", "/logout",
        "/debug", "/debug/", "/test", "/tests", "/internal", "/internal/",
        "/private", "/private/", "/backup", "/backup/", "/backups", "/bak",
        "/old", "/old/", "/temp", "/tmp", "/logs", "/log", "/config",
        "/settings", "/config.json", "/.env", "/.git", "/.svn", "/server-status",
        "/phpmyadmin", "/pma", "/mysql", "/webadmin", "/manager", "/console",
    ]

    # Technology fingerprints from response headers
    TECH_HEADER_SIGNATURES: Dict[str, List[Dict[str, str]]] = {
        "wordpress": [{"header": "x-powered-by", "pattern": "WordPress"},
                      {"header": "link", "pattern": "<https?://.*/wp-json"}],
        "drupal": [{"header": "x-powered-by", "pattern": "Drupal"},
                   {"header": "x-generator", "pattern": "Drupal"}],
        "joomla": [{"header": "x-powered-by", "pattern": "Joomla"},
                   {"header": "x-generator", "pattern": "Joomla"}],
        "django": [{"header": "x-powered-by", "pattern": "Django"},
                   {"header": "server", "pattern": "WSGIServer"}],
        "flask": [{"header": "x-powered-by", "pattern": "Werkzeug"}],
        "rails": [{"header": "x-powered-by", "pattern": "Phusion Passenger"},
                  {"header": "server", "pattern": "WEBrick|Puma|Unicorn"}],
        "laravel": [{"header": "x-powered-by", "pattern": "Laravel"}],
        "express": [{"header": "x-powered-by", "pattern": "Express"}],
        "nginx": [{"header": "server", "pattern": "nginx"}],
        "apache": [{"header": "server", "pattern": "Apache"}],
        "iis": [{"header": "server", "pattern": "Microsoft-IIS|IIS/"}],
        "tomcat": [{"header": "server", "pattern": "Tomcat"}],
        "jetty": [{"header": "server", "pattern": "Jetty"}],
        "nodejs": [{"header": "x-powered-by", "pattern": "Node"},
                   {"header": "server", "pattern": "Node"}],
        "php": [{"header": "x-powered-by", "pattern": "PHP"},
                {"header": "server", "pattern": "PHP"}],
        "java": [{"header": "server", "pattern": "Java|Servlet|JSP"}],
        "aspnet": [{"header": "x-powered-by", "pattern": "ASP.NET"},
                   {"header": "server", "pattern": "ASP.NET"}],
        "cloudflare": [{"header": "server", "pattern": "cloudflare"}],
        "akamai": [{"header": "server", "pattern": "Akamai"}],
    }

    # Body-based technology signatures
    TECH_BODY_SIGNATURES: Dict[str, List[str]] = {
        "wordpress": [r"wp-content", r"wp-includes", r"wp-json"],
        "drupal": [r"sites/default/files", r"drupal\.js", r"jquery\.update"],
        "joomla": [r"com_content", r"components/com_"],
        "laravel": [r"csrf-token", r"laravel"],
        "react": [r"react\.development\.js", r"__reactFiber", r"data-reactroot"],
        "angular": [r"ng-app", r"angular\.js", r"ng-controller"],
        "vue": [r"vue\.js", r"__vue__", r"v-app"],
        "jquery": [r"jquery[-.]\d", r"jquery\.min\.js"],
        "bootstrap": [r"bootstrap\.min\.css", r"bootstrap\.js"],
        "webpack": [r"webpackJsonp", r"__webpack_require__"],
        "nextjs": [r"__NEXT_DATA__", r"_next/static"],
        "nuxt": [r"__NUXT__"],
        "gatsby": [r"___gatsby", r"gatsby-\d"],
        "spring": [r"springframework", r"__spring"],
        "struts": [r"struts", r"action!="],
    }

    def __init__(self):
        self.discovered_endpoints: Dict[str, Dict[str, Any]] = {}
        self.technologies: Dict[str, Dict[str, Any]] = {}
        self.endpoint_technologies: Dict[str, List[str]] = {}
        self.discovery_stats: Dict[str, int] = {}

    def fingerprint_technologies(self, headers: Dict[str, str], body: str, url: str) -> List[str]:
        """Identify technologies from headers and body."""
        detected: List[str] = []
        header_lower = {k.lower(): v for k, v in headers.items()}

        for tech, signatures in self.TECH_HEADER_SIGNATURES.items():
            for sig in signatures:
                header_value = header_lower.get(sig["header"], "")
                if re.search(sig["pattern"], header_value, re.I):
                    detected.append(tech)
                    break

        body_lower = body.lower() if body else ""
        for tech, patterns in self.TECH_BODY_SIGNATURES.items():
            for pattern in patterns:
                if re.search(pattern, body_lower, re.I):
                    detected.append(tech)
                    break

        # Deduplicate preserving order
        seen: Set[str] = set()
        unique_detected = []
        for tech in detected:
            if tech not in seen:
                seen.add(tech)
                unique_detected.append(tech)

        if unique_detected:
            self.technologies[url] = {
                "technologies": unique_detected,
                "detected_at": time.time(),
            }
            self.endpoint_technologies[url] = unique_detected

        return unique_detected

    def discover_from_html(self, html: str, base_url: str) -> List[str]:
        """Extract endpoint candidates from HTML content."""
        candidates: List[str] = []
        if not html:
            return candidates

        # Links
        for match in re.findall(r'href=["\']([^"\']+)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        # Forms
        for match in re.findall(r'action=["\']([^"\']+)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        # Scripts and resources
        for match in re.findall(r'src=["\']([^"\']+)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        # API-like paths in inline JS
        for match in re.findall(r'["\'](/[a-zA-Z0-9_\-/\.]*(?:api|rest|graphql)[a-zA-Z0-9_\-/\.]*)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        return candidates

    def extract_parameters(self, html: str) -> List[str]:
        """Extract parameter names from forms and JS."""
        params: List[str] = []
        if not html:
            return params

        # Input fields
        for match in re.findall(r'name=["\']([^"\']+)["\']', html):
            if match and match not in params:
                params.append(match)

        # JS object keys that look like params
        for match in re.findall(r'["\']([a-z_]+)["\']\s*:', html):
            if match and match not in params and len(match) < 40:
                params.append(match)

        return params

    def generate_api_candidates(self, base_url: str) -> List[str]:
        """Generate API documentation candidates from base URL."""
        parsed = urlsplit(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        return [urljoin(origin, path) for path in self.API_DOC_PATHS]

    def generate_admin_candidates(self, base_url: str) -> List[str]:
        """Generate admin/sensitive path candidates."""
        parsed = urlsplit(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        return [urljoin(origin, path) for path in self.ADMIN_PATHS]

    def common_parameters(self) -> List[str]:
        """Common parameter names for discovery."""
        return [
            "id", "user_id", "user", "account", "account_id", "order_id",
            "file", "url", "redirect", "return", "next", "callback", "token",
            "role", "permission", "query", "search", "filter", "sort", "page",
            "limit", "offset", "uuid", "guid", "hash", "key", "secret",
            "debug", "test", "admin", "internal", "private", "tenant_id",
            "org_id", "org", "team_id", "project_id", "repo_id", "document_id",
            "email", "username", "password", "session", "csrf", "nonce",
            "state", "code", "redirect_uri", "client_id", "client_secret",
            "access_token", "refresh_token", "expires_in", "grant_type",
            "scope", "response_type", "method", "path", "template", "view",
            "include", "page_id", "category", "product", "item", "sku",
        ]

    def build_attack_surface(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Build attack surface summary from discovered endpoints."""
        surface: Dict[str, Any] = {
            "total_endpoints": len(endpoints),
            "by_method": {},
            "by_tech": {},
            "api_endpoints": 0,
            "admin_endpoints": 0,
            "auth_endpoints": 0,
            "upload_endpoints": 0,
        }

        for ep in endpoints:
            method = ep.get("method", "GET")
            surface["by_method"][method] = surface["by_method"].get(method, 0) + 1

            url = ep.get("url", "").lower()
            if "/api" in url or "graphql" in url:
                surface["api_endpoints"] += 1
            if any(admin in url for admin in ["/admin", "/wp-admin", "/administrator", "/manager"]):
                surface["admin_endpoints"] += 1
            if any(auth in url for auth in ["/login", "/auth", "/token", "/oauth", "/signin", "/register"]):
                surface["auth_endpoints"] += 1
            if "/upload" in url or "upload" in ep.get("params", "") or "/import" in url:
                surface["upload_endpoints"] += 1

        techs = self.endpoint_technologies
        for url, tech_list in techs.items():
            for tech in tech_list:
                surface["by_tech"][tech] = surface["by_tech"].get(tech, 0) + 1

        return surface
