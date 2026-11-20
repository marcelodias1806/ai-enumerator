#!/bin/bash

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}=== [AI-ENUMERATOR HEALTHCHECK & SELF-HEALING] ===${NC}\n"

if ! docker info >/dev/null 2>&1; then
    echo -e "${RED}[FALHA]${NC} Docker Desktop não está respondendo no WSL."
    exit 1
fi
echo -e "${GREEN}[OK]${NC} Docker Engine operacional."

check_infra_port() {
    local port=$1
    local name=$2
    if nc -z localhost "$port" 2>/dev/null || (exec 3<>/dev/tcp/localhost/"$port") 2>/dev/null; then
        echo -e "${GREEN}[OK]${NC} $name respondendo na porta $port."
    else
        echo -e "${YELLOW}[ATENÇÃO]${NC} $name não responde na porta $port."
    fi
}

check_infra_port 5432 "PostgreSQL"
check_infra_port 6379 "Redis"

check_and_restart_service() {
    local service_name=$1
    if systemctl is-active --quiet "$service_name"; then
        echo -e "${GREEN}[OK]${NC} Serviço systemd '$service_name' ativo."
    else
        echo -e "${YELLOW}[ATENÇÃO]${NC} Serviço '$service_name' parado ou em falha. Reiniciando..."
        sudo systemctl restart "$service_name"
        sleep 2
        if systemctl is-active --quiet "$service_name"; then
            echo -e "${GREEN}[OK]${NC} Serviço '$service_name' recuperado com sucesso."
        else
            echo -e "${RED}[FALHA]${NC} Falha ao iniciar '$service_name'."
        fi
    fi
}

echo -e "\n${BLUE}--- [Serviços da Aplicação] ---${NC}"
check_and_restart_service "ai-enum-web"
check_and_restart_service "ai-enum-celery"

echo -e "\n${BLUE}--- [Validação de Acesso Web] ---${NC}"
if curl -s -o /dev/null -w "%{http_code}" http://localhost:8001/health | grep -q "200\|301\|302"; then
    echo -e "${GREEN}✔ AI-Enumerator 100% operacional!${NC}"
    echo -e "  - Dashboard:    http://localhost:8001/dashboard"
    echo -e "  - Intelligence: http://localhost:8001/intelligence\n"
else
    echo -e "${YELLOW}⚠ Serviços em execução, aguardando resposta HTTP na porta 8001...${NC}\n"
fi
