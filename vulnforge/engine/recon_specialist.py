"""
Enhanced Reconnaissance Specialist for VulnForge.

Provides multi-strategy attack surface discovery:
- Endpoint discovery from crawl, JS analysis, API docs, technology patterns
- Parameter discovery and enrichment
- Technology fingerprinting from response headers/body
- GraphQL introspection support
- JavaScript framework detection
- Cloud provider metadata discovery
- WAF/CDN fingerprinting
"""
from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlparse


class ReconSpecialist:
    """Enhanced recon with multi-strategy discovery and fingerprinting."""

    # Common API documentation paths (OpenAPI/Swagger)
    API_DOC_PATHS = [
        "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
        "/openapi.json", "/openapi.yaml", "/api-docs", "/api/docs",
        "/api/swagger.json", "/api/v1/swagger.json", "/api/v2/swagger.json",
        "/v1/api-docs", "/v2/api-docs", "/api/openapi.json",
        "/.well-known/openapi.json", "/graphql", "/graphql/schema",
        "/api/graphql", "/graphql/sdl", "/.well-known/graphql-endpoint",
        "/docs", "/redoc", "/rapidoc", "/gui", "/graphiql",
    ]

    # GraphQL introspection query
    GRAPHQL_INTROSPECTION_QUERY = """
    query IntrospectionQuery {
      __schema {
        queryType { name }
        mutationType { name }
        subscriptionType { name }
        types {
          ...FullType
        }
        directives {
          name
          description
          locations
          args {
            ...InputValue
          }
        }
      }
    }

    fragment FullType on __Type {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          ...InputValue
        }
        type {
          ...TypeRef
        }
        isDeprecated
        deprecationReason
      }
      inputFields {
        ...InputValue
      }
      interfaces {
        ...TypeRef
      }
      enumValues(includeDeprecated: true) {
        name
        description
        isDeprecated
        deprecationReason
      }
      possibleTypes {
        ...TypeRef
      }
    }

    fragment InputValue on __InputValue {
      name
      description
      type {
        ...TypeRef
      }
      defaultValue
    }

    fragment TypeRef on __Type {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
            }
          }
        }
      }
    }
    """

    # Common admin and sensitive paths
    ADMIN_PATHS = [
        "/admin", "/admin/", "/administrator", "/administrator/", "/wp-admin",
        "/wp-admin/", "/drupal-admin", "/user/login", "/login", "/logout",
        "/debug", "/debug/", "/test", "/tests", "/internal", "/internal/",
        "/private", "/private/", "/backup", "/backup/", "/backups", "/bak",
        "/old", "/old/", "/temp", "/tmp", "/logs", "/log", "/config",
        "/settings", "/config.json", "/.env", "/.git", "/.svn", "/server-status",
        "/phpmyadmin", "/pma", "/mysql", "/webadmin", "/manager", "/console",
        "/api/v1/admin", "/api/admin", "/v1/admin", "/.env.example", "/.git/config",
    ]

    # Cloud metadata endpoints
    CLOUD_METADATA_PATHS = [
        "/.well-known/security.txt", "/security.txt",
        "/robots.txt", "/sitemap.xml",
        # AWS
        "http://169.254.169.254/latest/meta-data/", "http://169.254.169.254/latest/dynamic/instance-identity/",
        # GCP
        "http://169.254.169.254/computeMetadata/v1/",
        # Azure
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        # OCI
        "http://169.254.169.254/instance/",
    ]

    # WAF/CDN fingerprints from headers
    WAF_CDN_SIGNATURES: Dict[str, List[Dict[str, str]]] = {
        "cloudflare": [{"header": "server", "pattern": "cloudflare"}],
        "akamai": [{"header": "server", "pattern": "Akamai|AkamaiGHost"}],
        "fastly": [{"header": "x-fastly", "pattern": ".*"}],
        "aws": [{"header": "server", "pattern": "Server"}],
        "nginx": [{"header": "server", "pattern": "nginx"}],
        "apache": [{"header": "server", "pattern": "Apache"}],
        "iis": [{"header": "server", "pattern": "Microsoft-IIS|IIS/"}],
        "tomcat": [{"header": "server", "pattern": "Tomcat"}],
        "traefik": [{"header": "server", "pattern": "Traefik"}],
        "envoy": [{"header": "server", "pattern": "envoy"}],
        "haproxy": [{"header": "server", "pattern": "haproxy"}],
        "varnish": [{"header": "x-varnish", "pattern": ".*"}],
        "sucuri": [{"header": "server", "pattern": "Sucuri"}],
        "imperva": [{"header": "server", "pattern": "Imperva"}],
        "akamai-edge": [{"header": "x-akamai", "pattern": ".*"}],
    }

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
        "nodejs": [{"header": "x-powered-by", "pattern": "Node"},
                   {"header": "server", "pattern": "Node"}],
        "php": [{"header": "x-powered-by", "pattern": "PHP"},
                {"header": "server", "pattern": "PHP"}],
        "java": [{"header": "server", "pattern": "Java|Servlet|JSP"}],
        "aspnet": [{"header": "x-powered-by", "pattern": "ASP.NET"},
                   {"header": "server", "pattern": "ASP.NET"}],
        "spring": [{"header": "x-powered-by", "pattern": "Spring"}],
        "hibernate": [{"header": "x-powered-by", "pattern": "Hibernate"}],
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
        "svelte": [r"__SVELTE__|svelte\.(js|ts)", r"data-svelte"],
        "ember": [r"ember(-data)?", r"data-ember", r"ember-qunit"],
        "vuejs": [r"vue(-js)?\.(min\.js)?", r"__VUE__"],
        "angularjs": [r"ng(?:\.|\-)?app", r"ng-controller", r"ng-model"],
        "angular": [r"@angular/core", r"angular\.js"],
        "spring": [r"springframework", r"__spring"],
        "struts": [r"struts", r"action!="],
        "express": [r"express\.json", r"app\.use\(.*\)"],
        "fastify": [r"fastify", r"fast-\d+"],
        "nestjs": [r"@nestjs", r"__nestjs"],
        "backbone": [r"Backbone\(", r"Marionette\(", r"LayoutView"],
    }

    # JavaScript framework markers
    JS_FRAMEWORK_MARKERS: Dict[str, List[str]] = {
        "react": ["__REACT_FIBER_CONSOLE_LOG_ERROR_INACTIVE__", "data-reactroot", "react$", "react.production", "__react"],
        "vue": ["__VUE__", "vue(", "vue.runtime", "vue.component"],
        "angular": ["angular", "ng-app", "ng-controller", "@angular"],
        "svelte": ["__SVELTE_HMR__", "svelte(", "data-svelte"],
        "nextjs": ["__NEXT_DATA__", "_next/static", "next/font"],
        "nuxt": ["__NUXT__", "nuxt.config", "nuxtServerInit"],
        "gatsby": ["___ Gatsby ?", "gatsby-", "navigate("],
        "ember": ["ember(", "ember-data", "ember-qunit"],
        "backbone": ["Backbone(", "Marionette(", "LayoutView"],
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

        # WAF/CDN detection
        for waf, signatures in self.WAF_CDN_SIGNATURES.items():
            for sig in signatures:
                header_value = header_lower.get(sig["header"], "")
                if re.search(sig["pattern"], header_value, re.I):
                    detected.append(waf)
                    break

        # JS Framework detection
        for framework, markers in self.JS_FRAMEWORK_MARKERS.items():
            for marker in markers:
                try:
                    if re.search(marker, body, re.I):
                        detected.append(framework)
                        break
                except re.error:
                    continue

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

    def detect_js_framework(self, body: str) -> Optional[str]:
        """Detect JavaScript framework from page content."""
        if not body:
            return None
        for framework, markers in self.JS_FRAMEWORK_MARKERS.items():
            for marker in markers:
                try:
                    if re.search(marker, body, re.I):
                        return framework
                except re.error:
                    continue
        return None

    def discover_from_html(self, html: str, base_url: str) -> List[str]:
        """Extract endpoint candidates from HTML content."""
        candidates: List[str] = []
        if not html:
            return candidates

        # Links (<a href>, <link href>, etc.)
        for match in re.findall(r'href=["\']([^"\']+)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        # Form actions
        for match in re.findall(r'action=["\']([^"\']+)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        # Script sources
        for match in re.findall(r'src=["\']([^"\']+)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        # API-like paths in inline JS
        for match in re.findall(r'["\'](/[a-zA-Z0-9_\-/\.]*(?:api|rest|graphql|api-|/v\d+/|/\w+API)[a-zA-Z0-9_\-/\.]*)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        # OpenAPI/Swagger references in JS
        for match in re.findall(r'(?:"|\')(/[a-zA-Z0-9_\-/\.]*(?:openapi|swagger)[a-zA-Z0-9_\-/\.]*)["\']', html):
            absolute = urljoin(base_url, match)
            candidates.append(absolute)

        # Data attributes with API endpoints
        for match in re.findall(r'data-[\w-]+=["\']([^"\']+)["\']', html):
            if any(proto in match for proto in ['http', 'api', 'endpoint', '/api/']):
                absolute = urljoin(base_url, match)
                candidates.append(absolute)

        return candidates

    def extract_parameters(self, html: str) -> List[str]:
        """Extract parameter names from forms and JS."""
        params: List[str] = []
        if not html:
            return params

        # Input fields (name, id, data-* attributes)
        for match in re.findall(r'name=["\']([^"\']+)["\']', html):
            if match and match not in params:
                params.append(match)

        # JS object keys that look like params
        for match in re.findall(r'["\']([a-z_][a-z0-9_]{0,31})["\']\s*:', html):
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

    def generate_cloud_metadata_candidates(self, base_url: str) -> List[str]:
        """Generate cloud metadata endpoint candidates."""
        parsed = urlsplit(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        candidates = []
        for path in self.CLOUD_METADATA_PATHS:
            if path.startswith("http"):
                candidates.append(path)  # Full URL for cloud metadata
            else:
                candidates.append(urljoin(origin, path))
        return candidates

    def detect_graphql_endpoint(self, html: str, headers: Dict[str, str]) -> bool:
        """Check if response indicates GraphQL endpoint."""
        # Check headers
        content_type = headers.get('content-type', '').lower()
        if 'graphql' in content_type:
            return True

        # Check body for GraphQL indicators
        body_lower = html.lower() if html else ""
        graphql_indicators = [
            '"data":', '"errors":', '"__schema":', '"__type":',
            'graphql', 'relay-compiler', 'apollo', 'urql'
        ]
        for indicator in graphql_indicators:
            if indicator in body_lower:
                return True
        return False

    def extract_graphql_operations(self, body: str) -> List[Dict[str, Any]]:
        """Extract GraphQL operation definitions from body."""
        operations = []
        if not body:
            return operations

        # Find query/mutation definitions
        for match in re.finditer(r'(query|mutation)\s+(\w*)\s*\([^)]*\{[^}]*\}', body, re.I | re.S):
            operations.append({
                "type": match.group(1).lower(),
                "name": match.group(2) or "anonymous",
                "definition": match.group(0)[:200]
            })
        return operations

    def detect_server_type(self, headers: Dict[str, str]) -> Optional[str]:
        """Detect underlying server technology from response headers."""
        header_lower = {k.lower(): v for k, v in headers.items()}
        server = header_lower.get('server', '')
        powered_by = header_lower.get('x-powered-by', '')

        if server:
            if 'nginx' in server.lower():
                return 'nginx'
            if 'apache' in server.lower():
                return 'apache'
            if 'microsoft-iis' in server.lower():
                return 'iis'
            if 'cloudflare' in server.lower():
                return 'cloudflare'
            if 'akamai' in server.lower():
                return 'akamai'

        if powered_by:
            return powered_by

        return None

    def check_security_headers(self, headers: Dict[str, str]) -> Dict[str, bool]:
        """Check for presence of security-related headers."""
        header_lower = {k.lower(): v for k, v in headers.items()}
        security_headers = {
            "X-Frame-Options": bool(header_lower.get("x-frame-options")),
            "X-Content-Type-Options": bool(header_lower.get("x-content-type-options")),
            "Content-Security-Policy": bool(header_lower.get("content-security-policy")),
            "Strict-Transport-Security": bool(header_lower.get("strict-transport-security")),
            "X-XSS-Protection": bool(header_lower.get("x-xss-protection")),
            "Referrer-Policy": bool(header_lower.get("referrer-policy")),
            "Permissions-Policy": bool(header_lower.get("permissions-policy")),
            "Cache-Control": bool(header_lower.get("cache-control")),
        }
        present = sum(1 for v in security_headers.values() if v)
        security_headers["present_count"] = present
        return security_headers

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
            # Additional API parameters
            "api_key", "apikey", "_apikey", "key_id", "api_version",
            "format", "callback_url", "webhook", "signature", "timestamp",
            "nonce", "version", "fields", "expand", "embed", "populate",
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
            "graphql_endpoints": 0,
            "cloud_metadata_exposed": False,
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
            if "graphql" in url or "query" in url:
                surface["graphql_endpoints"] += 1
            # Check for cloud metadata exposure
            if "169.254" in url or "metadata" in url or "computeMetadata" in url:
                surface["cloud_metadata_exposed"] = True

        techs = self.endpoint_technologies
        for url, tech_list in techs.items():
            for tech in tech_list:
                surface["by_tech"][tech] = surface["by_tech"].get(tech, 0) + 1

        # Check for exposed cloud metadata
        if surface["cloud_metadata_exposed"]:
            surface["by_tech"]["cloud_metadata"] = surface["by_tech"].get("cloud_metadata", 0) + 1

        return surface
