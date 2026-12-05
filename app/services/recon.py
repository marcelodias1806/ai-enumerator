import asyncio
import logging
import re
import socket
import httpx

logger = logging.getLogger("ai_enumerator.recon")

DOMAIN_VALID_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Lista de sufixos públicos (eSLDs/TLDs) que jamais devem ser enumerados como domínio raiz
PUBLIC_SUFFIX_BLOCKLIST = {
    "com", "net", "org", "io", "ai", "app", "dev", "co", "cloud", "tech", "me", "xyz",
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "mil.br", "jus.br", "leg.br",
    "co.uk", "org.uk", "com.au", "com.ar", "com.mx", "co.jp", "com.cn",
}


def clean_domain(raw: str) -> str:
    """Higieniza o domínio raiz preservando letras iniciais (h, t, p, s)."""
    d = str(raw or "").strip().lower()
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/")[0].split("?")[0].split("#")[0].split(":")[0].strip(".")
    if d.startswith("*."):
        d = d[2:]
    return d


def validate_root_domain(domain: str) -> None:
    """Bloqueia TLDs/sufixos públicos para evitar enumeração em massa de domínios não relacionados."""
    if not domain or not DOMAIN_VALID_RE.match(domain):
        raise ValueError(f"Domínio inválido: '{domain}'. Informe um domínio completo (ex: exemplo.com.br).")
    parts = domain.split(".")
    if domain in PUBLIC_SUFFIX_BLOCKLIST or len(parts) < 2:
        raise ValueError(
            f"O alvo '{domain}' é um domínio de topo/sufixo público. "
            "Informe o domínio específico do fornecedor (ex: ferramenta.com.br)."
        )
    if len(parts) == 2 and parts[1] == "br":
        raise ValueError(
            f"O alvo '{domain}' é uma categoria de registro .br. "
            "Informe o domínio completo da IA (ex: ferramenta.com.br)."
        )


def is_valid_subdomain(candidate: str, root_domain: str) -> bool:
    if not candidate or len(candidate) > 253:
        return False
    if root_domain in PUBLIC_SUFFIX_BLOCKLIST:
        return False
    if not (candidate == root_domain or candidate.endswith(f".{root_domain}")):
        return False
    return bool(DOMAIN_VALID_RE.match(candidate))


async def _fetch_crtsh(client: httpx.AsyncClient, domain: str) -> tuple[str, set[str]]:
    found: set[str] = set()
    try:
        resp = await client.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=25.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list):
                for entry in data[:15000]:
                    name_value = str(entry.get("name_value", ""))
                    for line in name_value.splitlines():
                        sub = clean_domain(line)
                        if is_valid_subdomain(sub, domain):
                            found.add(sub)
    except Exception as exc:
        logger.warning(f"[crt.sh] Falha ao consultar {domain}: {exc}")
    return "crt.sh", found


async def _fetch_hackertarget(client: httpx.AsyncClient, domain: str) -> tuple[str, set[str]]:
    found: set[str] = set()
    try:
        resp = await client.get(
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            timeout=15.0,
        )
        if resp.status_code == 200 and "API count exceeded" not in resp.text and "error" not in resp.text.lower()[:40]:
            for line in resp.text.splitlines():
                host_part = line.split(",")[0]
                sub = clean_domain(host_part)
                if is_valid_subdomain(sub, domain):
                    found.add(sub)
    except Exception as exc:
        logger.warning(f"[hackertarget] Falha ao consultar {domain}: {exc}")
    return "hackertarget", found


async def _fetch_otx(client: httpx.AsyncClient, domain: str) -> tuple[str, set[str]]:
    found: set[str] = set()
    try:
        resp = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=15.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            for item in data.get("passive_dns", []):
                sub = clean_domain(item.get("hostname", ""))
                if is_valid_subdomain(sub, domain):
                    found.add(sub)
    except Exception as exc:
        logger.warning(f"[alienvault-otx] Falha ao consultar {domain}: {exc}")
    return "alienvault_otx", found


async def _fetch_anubis(client: httpx.AsyncClient, domain: str) -> tuple[str, set[str]]:
    found: set[str] = set()
    try:
        resp = await client.get(
            f"https://jldc.me/anubis/subdomains/{domain}",
            timeout=15.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list):
                for item in data:
                    sub = clean_domain(item)
                    if is_valid_subdomain(sub, domain):
                        found.add(sub)
    except Exception as exc:
        logger.warning(f"[anubis-db] Falha ao consultar {domain}: {exc}")
    return "anubis_db", found


async def _resolve_one(sem: asyncio.Semaphore, host: str) -> tuple[str, bool]:
    async with sem:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.run_in_executor(
                    None, lambda: socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
                ),
                timeout=3.5,
            )
            return host, bool(infos)
        except Exception:
            return host, False


async def _discover_async(target_domain: str, filter_live: bool = True) -> dict[str, list[str]]:
    domain = clean_domain(target_domain)
    validate_root_domain(domain)

    sources_map: dict[str, set[str]] = {domain: {"root_target"}}
    headers = {"User-Agent": "Mozilla/5.0 (compatible; AI-Enumerator/1.1)"}

    async with httpx.AsyncClient(headers=headers, follow_redirects=True) as client:
        results = await asyncio.gather(
            _fetch_crtsh(client, domain),
            _fetch_hackertarget(client, domain),
            _fetch_otx(client, domain),
            _fetch_anubis(client, domain),
            return_exceptions=True,
        )

    for res in results:
        if isinstance(res, tuple):
            src_name, hosts = res
            for h in hosts:
                sources_map.setdefault(h, set()).add(src_name)

    candidates = sorted(sources_map.keys())
    if not filter_live:
        return {h: sorted(sources_map[h]) for h in candidates}

    sem = asyncio.Semaphore(40)
    dns_checks = await asyncio.gather(*(_resolve_one(sem, h) for h in candidates))
    live_map: dict[str, list[str]] = {}
    for host, is_live in dns_checks:
        if is_live:
            live_map[host] = sorted(sources_map[host])

    return live_map


def discover_subdomains_detailed(target_domain: str, filter_live: bool = True) -> dict[str, list[str]]:
    """
    Executa descoberta passiva multi-fonte (crt.sh, HackerTarget, AlienVault OTX, Anubis-DB)
    e resolução DNS concorrente em lote. Retorna {subdominio: [fontes...]}.
    """
    return asyncio.run(_discover_async(target_domain, filter_live=filter_live))


def discover_subdomains(target_domain: str, filter_live: bool = True) -> list[str]:
    """Retorna lista ordenada de subdomínios ativos descobertos."""
    return sorted(discover_subdomains_detailed(target_domain, filter_live=filter_live).keys())
