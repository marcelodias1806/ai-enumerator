from __future__ import annotations

import json
import re
from app.models import Category

# Tokens que indicam endpoints programáticos de API, inferência ou distribuição de pesos/modelos
API_INFERENCE_TOKENS = {
    "api", "apis", "gateway", "gw", "inference", "infer", "predict", "v1", "v2",
    "ws", "wss", "stream", "streaming", "rpc", "grpc", "mcp", "model", "models",
    "registry", "hub", "weights", "download", "transfer", "ollama", "vllm", "runtime",
    "sdk", "webhook", "webhooks", "events", "telemetry", "ingest"
}

# Tokens que indicam interfaces interativas de IA, IDEs ou workspaces produtivos
APP_WORKSPACE_TOKENS = {
    "chat", "app", "apps", "studio", "console", "platform", "workspace", "workspaces",
    "playground", "copilot", "code", "coding", "ide", "agent", "agents", "assistant",
    "ai", "genai", "gpt", "claude", "gemini", "pro", "enterprise", "team", "teams",
    "business", "b2b", "cloud", "labs", "preview", "beta", "alpha", "sandbox", "editor"
}

# Tokens que indicam portais de autenticação, SSO, faturamento ou gestão de conta
AUTH_BILLING_TOKENS = {
    "auth", "auth0", "login", "signin", "sso", "oauth", "oauth2", "oidc", "id",
    "identity", "accounts", "account", "billing", "pay", "payment", "payments",
    "checkout", "subscribe", "subscription", "portal", "admin", "manage", "iam", "token"
}

# Tokens que indicam páginas institucionais, documentação, status ou infraestrutura auxiliar
INFO_SUPPORT_TOKENS = {
    "docs", "doc", "documentation", "status", "statuspage", "help", "helpcenter",
    "support", "kb", "faq", "blog", "blogs", "news", "press", "media", "careers",
    "career", "jobs", "about", "company", "legal", "privacy", "terms", "trust",
    "security", "compliance", "academy", "learn", "training", "edu", "education",
    "community", "forum", "forums", "discuss", "events", "event", "webinar",
    "changelog", "updates", "release", "releases", "marketing", "promo", "landing",
    "www", "static", "assets", "cdn-static", "images", "img", "fonts", "brand",
    "mail", "smtp", "imap", "pop", "mx", "mx1", "mx2", "ns1", "ns2", "dns",
    "autodiscover", "lyncdiscover", "sip", "vpn", "remote", "intranet"
}

CODING_TOKENS = {"copilot", "code", "coding", "ide", "cursor", "windsurf", "codeium", "replit"}
REGISTRY_TOKENS = {"models", "model", "registry", "hub", "weights", "hf", "xethub", "cas-server"}


def _extract_host_tokens(hostname: str) -> list[str]:
    host = (hostname or "").strip().lower().rstrip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return []
    # Ignora TLD e domínio raiz (últimos 2 labels; ou 3 se .com.br / .org.br / .co.uk)
    if len(parts) >= 4 and parts[-2] in {"com", "org", "net", "gov", "edu", "co"} and len(parts[-1]) == 2:
        sub_labels = parts[:-3]
    else:
        sub_labels = parts[:-2]

    tokens: list[str] = []
    for lbl in sub_labels:
        tokens.append(lbl)
        for piece in re.split(r"[-_0-9]+", lbl):
            if piece and len(piece) >= 2:
                tokens.append(piece)
    return tokens


def infer_category_for_subdomain(hostname: str, fallback_category: Category) -> Category:
    """Refina a categoria técnica do ativo durante o Recon com base nos padrões do subdomínio."""
    if fallback_category == Category.enterprise_approved:
        return fallback_category

    tokens = set(_extract_host_tokens(hostname))
    if not tokens:
        return fallback_category

    if tokens & {"api", "apis", "gateway", "inference", "v1", "rpc", "grpc", "mcp"}:
        return Category.ai_api
    if tokens & CODING_TOKENS:
        return Category.ai_coding
    if tokens & REGISTRY_TOKENS:
        return Category.model_registry
    if tokens & {"ollama", "vllm", "runtime", "lmstudio"}:
        return Category.llm_runtime

    return fallback_category


def classify_subdomain_role(
    hostname: str,
    category: Category | None = None,
    *,
    http_location: str | None = None,
    redirect_chain: str | None = None,
    http_content_type: str | None = None,
    dns_cname: str | None = None,
) -> dict:
    """
    Classifica a função operacional e o nível de ruído/risco de um subdomínio
    cruzando padrões de hostname com metadados DNS/HTTP capturados pela sonda.
    Retorna:
      - role: api_inference | app_workspace | auth_billing | info_support
      - label: rótulo legível para UI
      - vector_pts: peso de vetor técnico (0 a 30) ajustado pela função real
      - is_noise: True se for subdomínio informativo/suporte de baixo risco
    """
    host = (hostname or "").strip().lower().rstrip(".")
    tokens = _extract_host_tokens(host)
    token_set = set(tokens)

    # 1. Evidências via metadados HTTP / CNAME da sonda
    cname_low = (dns_cname or "").lower()
    loc_low = (http_location or "").lower()
    ctype_low = (http_content_type or "").lower()
    chain_low = (redirect_chain or "").lower()

    if any(k in cname_low for k in ("statuspage.io", "gitbook.io", "readme.io", "zendesk.com", "intercom.help", "freshdesk.com", "ghost.io", "hubspot")):
        return {
            "role": "info_support",
            "label": "Informativo / Docs",
            "vector_pts": 3,
            "is_noise": True,
        }

    if any(k in loc_low or k in chain_low for k in ("/docs", "/help", "/support", "/blog", "/status", "/careers", "/legal", "/privacy")):
        return {
            "role": "info_support",
            "label": "Informativo / Docs",
            "vector_pts": 3,
            "is_noise": True,
        }

    if any(k in loc_low or k in chain_low for k in ("/login", "/signin", "/oauth", "/auth", "auth.", "login.", "accounts.")):
        return {
            "role": "auth_billing",
            "label": "Auth / Conta",
            "vector_pts": 10,
            "is_noise": False,
        }

    # 2. Análise léxica dos labels do subdomínio (prioridade: API -> Auth -> Info -> App)
    if token_set & API_INFERENCE_TOKENS or category in {Category.ai_api, Category.model_registry, Category.model_cdn, Category.llm_runtime}:
        # Se for explicitamente docs.api... ou status.api..., ainda trata como informativo
        if tokens and tokens[0] in INFO_SUPPORT_TOKENS:
            return {
                "role": "info_support",
                "label": "Informativo / Docs",
                "vector_pts": 3,
                "is_noise": True,
            }
        pts = 30 if category in {Category.model_registry, Category.llm_runtime} else (28 if category == Category.model_cdn else 26)
        return {
            "role": "api_inference",
            "label": "API / Inferência",
            "vector_pts": pts,
            "is_noise": False,
        }

    if token_set & AUTH_BILLING_TOKENS:
        return {
            "role": "auth_billing",
            "label": "Auth / Conta",
            "vector_pts": 10,
            "is_noise": False,
        }

    if token_set & INFO_SUPPORT_TOKENS:
        return {
            "role": "info_support",
            "label": "Informativo / Docs",
            "vector_pts": 3,
            "is_noise": True,
        }

    if "application/json" in ctype_low or "grpc" in ctype_low:
        return {
            "role": "api_inference",
            "label": "API / Inferência",
            "vector_pts": 26,
            "is_noise": False,
        }

    # 3. Default: domínio raiz ou aplicação web / workspace interativo
    pts = 24 if category == Category.ai_coding else 18
    return {
        "role": "app_workspace",
        "label": "App / Workspace",
        "vector_pts": pts,
        "is_noise": False,
    }
