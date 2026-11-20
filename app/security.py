from datetime import datetime, timedelta, timezone
import ipaddress
from fastapi import Cookie, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session
import jwt
from jwt import InvalidTokenError
from pwdlib import PasswordHash

from app.config import settings
from app.db import get_db
from app.models import User, UserRole, utcnow_naive

password_hash = PasswordHash.recommended()
COOKIE_NAME = "ai_enum_session"

ROLE_LEVEL = {UserRole.viewer: 10, UserRole.analyst: 20, UserRole.admin: 30}

def hash_password(password: str) -> str:
    return password_hash.hash(password)

def verify_password(password: str, encoded: str) -> bool:
    return password_hash.verify(password, encoded)

def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "usr": user.username,
        "role": user.role.value,
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_ttl_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")

def authenticate(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(select(User).where(User.username == username))
    if not user or not user.is_active or not verify_password(password, user.password_hash):
        return None
    user.last_login_at = utcnow_naive()
    db.commit()
    return user

def current_user(
    ai_enum_session: str | None = Cookie(default=None),
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    token = ai_enum_session
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required")
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
        user_id = int(payload["sub"])
    except (InvalidTokenError, KeyError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid session")
    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="inactive user")
    return user

def require_role(minimum: UserRole):
    def dep(user: User = Depends(current_user)) -> User:
        if ROLE_LEVEL[user.role] < ROLE_LEVEL[minimum]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient role")
        return user
    return dep

require_viewer = require_role(UserRole.viewer)
require_analyst = require_role(UserRole.analyst)
require_admin = require_role(UserRole.admin)

def _check_feed_ip_allowlist(request: Request):
    raw_allow = (settings.feed_allowed_ips or "").strip()
    if not raw_allow:
        return
    client_ip_str = request.client.host if request.client else ""
    try:
        client_ip = ipaddress.ip_address(client_ip_str)
    except ValueError:
        raise HTTPException(status_code=403, detail="feed client ip not allowed")

    for entry in raw_allow.split(","):
        cidr = entry.strip()
        if not cidr:
            continue
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if client_ip in net:
                return
        except ValueError:
            continue
    raise HTTPException(status_code=403, detail="feed client ip not in allowlist")

def require_feed_token(
    request: Request,
    token: str | None = Query(default=None),
    x_feed_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    _check_feed_ip_allowlist(request)
    bearer_tok = None
    if authorization and authorization.lower().startswith("bearer "):
        bearer_tok = authorization.split(" ", 1)[1].strip()
    supplied = x_feed_token or bearer_tok or token
    if not settings.feed_token or supplied != settings.feed_token:
        raise HTTPException(status_code=401, detail="invalid feed token")

def security_hardening_warnings() -> list[str]:
    warnings = []
    if not settings.jwt_secret or settings.jwt_secret.startswith("change-this") or len(settings.jwt_secret) < 32:
        warnings.append("JWT_SECRET está usando o valor padrão de exemplo no .env — altere para uma chave aleatória de 32+ caracteres.")
    if not settings.feed_token or settings.feed_token == "change-this-feed-token":
        warnings.append("FEED_TOKEN está usando o valor padrão de exemplo no .env — gere um token forte antes de expor os feeds EDL para o firewall.")
    return warnings

def hash_probe_token(token: str) -> str:
    import hashlib
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
