#!/usr/bin/env bash
# ==============================================================================
# Testes do instalador Linux: leituras com saída longa sem SIGPIPE (código 141).
#
# Rodar da raiz do repositório Scripts (não precisa de root):
#   bash Alloy/testes/instalador-linux-sigpipe.testes.sh
#
# O instalador roda com "pipefail". Um awk que sai no primeiro acerto fecha o
# pipe e o produtor morre por SIGPIPE (141). A escolha da versão do Alloy já é
# coberta em instalador-linux-alloy-versao.testes.sh; aqui ficam a detecção do
# IP do iDRAC (ipmitool) e o IP local do syslog (ip route).
# ==============================================================================

# As funções falsas só são chamadas pelo instalador carregado com "source" (SC2317).
# shellcheck disable=SC2034,SC1090,SC2317
set -uo pipefail

AQUI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALADOR="${AQUI}/../install-nextec-monitoring-linux-v2.sh"

PASSOU=0
FALHOU=0

conferir() {
  local descricao="$1" obtido="$2" esperado="$3"
  if [[ "$obtido" == "$esperado" ]]; then
    PASSOU=$((PASSOU + 1))
    echo "  ok    ${descricao}"
  else
    FALHOU=$((FALHOU + 1))
    echo "  FALHA ${descricao}: obtido '${obtido}', esperado '${esperado}'"
  fi
}

# Saída do ipmitool com o IP logo no começo e muitas linhas depois (maior que o
# buffer do pipe), para o SIGPIPE aparecer sempre.
ipmitool_longo() {
  local i
  echo "Set in Progress         : Set Complete"
  echo "IP Address Source       : Static Address"
  echo "IP Address              : 10.20.30.40"
  for ((i = 0; i < 20000; i++)); do
    echo "Linha de enchimento ${i} para passar do buffer do pipe"
  done
}

# Saída do "ip route get" com o src no começo e linhas longas depois.
ip_route_longo() {
  local i
  echo "10.1.1.9 via 10.1.1.1 dev eth0 src 10.1.1.50 uid 0"
  for ((i = 0; i < 20000; i++)); do
    echo "    cache ${i} src 192.0.2.${i}"
  done
}

# ------------------------------------------------------------------------------
echo "1. Comportamento antigo (awk com exit) falha com 141: o teste enxerga o problema"
antigo="$( set -o pipefail; ipmitool_longo | awk -F': *' '/^IP Address[[:space:]]*:/ {print $2; exit}'; echo "codigo=$?" )"
conferir "iDRAC antigo devolve 141" "$(grep -o 'codigo=[0-9]*' <<<"$antigo")" "codigo=141"

echo "2. iDRAC: IP lido com saída longa do ipmitool"
saida="$(
  (
    source "$INSTALADOR"; trap - ERR; set +e; set -o pipefail
    ipmitool() { ipmitool_longo; }
    timeout() { shift; "$@"; }
    sys_vendor="Dell Inc."
    # Isola só a linha do pipeline do instalador, sem depender do hardware.
    linha="$(grep -m1 'IDRAC_ENDERECO="\$(timeout 15 ipmitool' "$INSTALADOR")"
    eval "${linha#"${linha%%IDRAC_ENDERECO=*}"}"
    codigo=$?
    echo "${IDRAC_ENDERECO}"
    echo "codigo=${codigo}"
  )
)"
conferir "imprime o primeiro IP" "$(head -n1 <<<"$saida")" "10.20.30.40"
conferir "termina com código 0" "$(tail -n1 <<<"$saida")" "codigo=0"

echo "3. IP local do syslog com saída longa do ip route"
saida="$(
  (
    source "$INSTALADOR"; trap - ERR; set +e; set -o pipefail
    syslog_origens() { echo "x|10.1.1.9"; }
    ip() { ip_route_longo; }
    syslog_endereco_local
    echo "codigo=$?"
  )
)"
conferir "imprime só o primeiro src" "$(head -n1 <<<"$saida")" "10.1.1.50"
conferir "uma linha de endereço" "$(grep -c '^[0-9]' <<<"$saida")" "1"
conferir "termina com código 0" "$(tail -n1 <<<"$saida")" "codigo=0"

echo "4. Sem acerto: vazio e sem erro"
saida="$(
  (
    source "$INSTALADOR"; trap - ERR; set +e; set -o pipefail
    syslog_origens() { echo "x|10.1.1.9"; }
    ip() { echo "unreachable"; }
    syslog_endereco_local
    echo "codigo=$?"
  )
)"
conferir "sem src não imprime endereço" "$(head -n1 <<<"$saida")" "codigo=0"

echo "5. O instalador não tem mais awk com exit antecipado nessas duas leituras"
conferir "sem 'print \$2; exit' no iDRAC" "$(grep -c "IP Address\[\[:space:\]\]\*:/ {print \$2; exit}" "$INSTALADOR" || true)" "0"
conferir "sem '; exit}}' no ip route" "$(grep -c 'src") {print \$(i+1); exit}' "$INSTALADOR" || true)" "0"

echo
echo "Resultado: ${PASSOU} ok, ${FALHOU} falha(s)."
[[ "$FALHOU" == "0" ]]
