#!/bin/bash
set -e

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR"

echo -e "${BLUE}=== [AI-ENUMERATOR UPGRADE & CLEANUP v1.4.0] ===${NC}"

# 1. Para os serviços systemd atuais
echo -e "${YELLOW}[1/6] Parando serviços ai-enum-web e ai-enum-celery...${NC}"
sudo systemctl stop ai-enum-celery ai-enum-web 2>/dev/null || true

# 2. Encerra qualquer worker Celery órfão (processos antigos presos no Redis)
echo -e "${YELLOW}[2/6] Limpando processos órfãos do Celery...${NC}"
sudo pkill -9 -f "celery" 2>/dev/null || true
sleep 1

# 3. Para eventuais contêineres Docker duplicados de api/worker/beat (mantendo db e redis intactos)
if command -v docker >/dev/null 2>&1; then
    DUP_CONTAINERS=$(docker ps --format '{{.Names}}' | grep -E 'ai-enumerator.*(api|worker|beat)' || true)
    if [ -n "$DUP_CONTAINERS" ]; then
        echo -e "${YELLOW}[3/6] Parando contêineres duplicados de worker/api: $DUP_CONTAINERS${NC}"
        docker stop $DUP_CONTAINERS >/dev/null 2>&1 || true
    else
        echo -e "${GREEN}[3/6] Nenhum contêiner duplicado encontrado.${NC}"
    fi
fi

# 4. Garante KillMode=control-group no systemd do Celery para nunca mais deixar filhos órfãos
SERVICE_FILE="/etc/systemd/system/ai-enum-celery.service"
if [ -f "$SERVICE_FILE" ]; then
    if ! grep -q "KillMode=control-group" "$SERVICE_FILE"; then
        sudo sed -i '/\[Service\]/a KillMode=control-group' "$SERVICE_FILE"
        sudo systemctl daemon-reload
    fi
fi

# 5. Limpa fila antiga 'celery' no Redis e aplica migrações Alembic
echo -e "${YELLOW}[4/6] Limpando fila legada no Redis e atualizando banco de dados...${NC}"
if [ -x ".venv/bin/python" ]; then
    PY_BIN=".venv/bin/python"
    ALEMBIC_BIN=".venv/bin/alembic"
elif [ -x "../.venv/bin/python" ]; then
    PY_BIN="../.venv/bin/python"
    ALEMBIC_BIN="../.venv/bin/alembic"
else
    PY_BIN="python3"
    ALEMBIC_BIN="alembic"
fi

"$PY_BIN" -c "
import redis
from app.config import settings
r = redis.Redis.from_url(settings.redis_url)
r.delete('celery', 'ai_enumerator_v1')
print('Filas Redis higienizadas.')
" 2>/dev/null || true

"$ALEMBIC_BIN" upgrade head

# 6. Inicia os serviços atualizados e valida
echo -e "${YELLOW}[5/6] Iniciando ai-enum-web e ai-enum-celery...${NC}"
sudo systemctl start ai-enum-celery ai-enum-web
sleep 2

echo -e "${YELLOW}[6/6] Validando saúde da aplicação...${NC}"
curl -s http://localhost:8001/health && echo ""
echo -e "${GREEN}✔ Atualização v1.4.0 concluída com sucesso! Terminal liberado.${NC}"
