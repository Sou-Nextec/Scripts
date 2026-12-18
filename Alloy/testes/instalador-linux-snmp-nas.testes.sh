#!/usr/bin/env bash
# ==============================================================================
# Testes do instalador Linux: leitura SNMP de NAS (perfil "lento" e timeout 110s).
#
# Causa: o QNAP da DTV levou de 27 s a 53 s por leitura (dez/2026) com o volume
# cheio e snapshots montados. Com scrape_timeout de 60s, qualquer oscilação
# perdia a leitura inteira e o painel mostrava "NAS sem resposta". Um ajuste só
# no config.alloy do cliente era sobrescrito na regeração, então o perfil sai
# do tipo do alvo ("storage") dentro do instalador.
#
# Rodar da raiz do repositório Scripts (não precisa de root):
#   bash Alloy/testes/instalador-linux-snmp-nas.testes.sh
# ==============================================================================
set -uo pipefail

AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALADOR="${AQUI}/../install-nextec-monitoring-linux-v2.sh"
BASE="$(mktemp -d -t instalador-snmp-nas.XXXXXX)"
trap 'rm -rf "$BASE"' EXIT

PASSOU=0
FALHOU=0

conferir() {
  local descricao="$1" obtido="$2" esperado="$3"
  if [[ "$obtido" == "$esperado" ]]; then
    PASSOU=$((PASSOU + 1)); echo "  ok    ${descricao}"
  else
    FALHOU=$((FALHOU + 1)); echo "  FALHA ${descricao}: obtido '${obtido}', esperado '${esperado}'"
  fi
}

# gerar ALVO...: gera o config.alloy com os alvos SNMP dados e devolve o caminho.
gerar() {
  local nome="$1"; shift
  local dir="${BASE}/${nome}"
  mkdir -p "$dir"
  (
    # shellcheck disable=SC1090
    source "$INSTALADOR"
    trap - ERR
    set +e
    CONFIG_DIR="${dir}/alloy"; CONFIG_FILE="${CONFIG_DIR}/config.alloy"; BACKUP_DIR="${CONFIG_DIR}/backup"
    MONITOR_SERVER=0; COLLECTOR=1; ENABLE_SNMP=1; ENABLE_LOGS=0; ENABLE_DOCKER=0
    ENABLE_DATABASES=0; ENABLE_BLACKBOX=0; ENABLE_EXPORTERS=0
    CLIENTE=teste; HOST_LABEL=h; AMBIENTE=producao; LOCAL=matriz; CRITICIDADE=alto
    SNMP_AUTH_FILE="${dir}/inexistente"; SNMP_FILE="${dir}/snmp.yml"
    SNMP_TARGETS=("$@")
    generate_config >/dev/null 2>&1
  )
  echo "${dir}/alloy/config.alloy"
}

contar() { grep -c -- "$2" "$1" || true; }

echo "Caso 1: NAS e firewall juntos"
cfg="$(gerar nas_e_fw "nas_qnap|192.168.1.5|qnap_v2c|nas_v2c|storage|linux" "fw_pfsense|192.168.1.254|pfsense_v2c|fw_v2c|firewall|pfsense")"
conferir "config gerado" "$([[ -s "$cfg" ]] && echo sim || echo não)" "sim"
conferir "um bloco walk_param lento" "$(contar "$cfg" 'walk_param "lento"')" "1"
conferir "perfil com timeout de 30s" "$(contar "$cfg" 'timeout = "30s"')" "1"
conferir "perfil com 1 tentativa" "$(contar "$cfg" 'retries = 1')" "1"
conferir "só o NAS usa o perfil" "$(contar "$cfg" 'walk_params = "lento"')" "1"
conferir "o perfil está no alvo do NAS" "$(awk '/target "nas_qnap"/,/labels/' "$cfg" | grep -c 'walk_params = "lento"')" "1"
conferir "o firewall não usa o perfil" "$(awk '/target "fw_pfsense"/,/labels/' "$cfg" | grep -c 'walk_params')" "0"
conferir "scrape SNMP com timeout de 110s" "$(awk '/^prometheus.scrape "snmp"/,/^}/' "$cfg" | grep -c 'scrape_timeout  = "110s"')" "1"
conferir "scrape SNMP mantém intervalo de 120s" "$(awk '/^prometheus.scrape "snmp"/,/^}/' "$cfg" | grep -c 'scrape_interval = "120s"')" "1"
conferir "timeout de 60s não volta" "$(awk '/^prometheus.scrape "snmp"/,/^}/' "$cfg" | grep -c '"60s"')" "0"

echo "Caso 2: só firewall, sem perfil lento"
cfg="$(gerar so_fw "fw_pfsense|192.168.1.254|pfsense_v2c|fw_v2c|firewall|pfsense")"
conferir "sem bloco walk_param" "$(contar "$cfg" 'walk_param')" "0"
conferir "timeout de 110s vale para todos" "$(awk '/^prometheus.scrape "snmp"/,/^}/' "$cfg" | grep -c '"110s"')" "1"

echo "Caso 3: dois NAS, um só bloco de perfil"
cfg="$(gerar dois_nas "nas_a|10.0.0.1|qnap_v2c|nas_v2c|storage|linux" "nas_b|10.0.0.2|synology_v2c|nas_v2c|storage|linux")"
conferir "perfil declarado uma vez" "$(contar "$cfg" 'walk_param "lento"')" "1"
conferir "os dois NAS usam o perfil" "$(contar "$cfg" 'walk_params = "lento"')" "2"

echo
echo "Resultado: ${PASSOU} ok, ${FALHOU} falha(s)"
[[ "$FALHOU" -eq 0 ]]
