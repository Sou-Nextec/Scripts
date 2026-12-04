# -*- coding: utf-8 -*-
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("aplicar_regras_noc", os.path.join(AQUI, "..", "aplicar-regras-noc.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

UIDS = {"nx-servico-monitorado-fora", "nx-servico-monitorado-lento", "nx-site-fora",
        "nx-site-inacessivel-so-dentro", "nx-site-inacessivel-so-fora", "nx-site-sem-sonda-externa",
        "nx-central-sem-sonda-externa"}

# Único critério de "a central consegue sondar a internet": algum controle externo com a ÚLTIMA amostra
# em sucesso e recente (menos de 150 s, cinco coletas de 30 s). Vale igual em todas as regras que dependem
# da saúde da sonda externa e na regra que avisa a perda dela.
CONTROLE_SAUDAVEL = ('max((probe_success{origem="controle_externo"} == 1) and '
                     '(time() - timestamp(probe_success{origem="controle_externo"}) < 150))')
REGRAS_QUE_DEPENDEM_DO_CONTROLE = ("nx-site-fora", "nx-site-inacessivel-so-fora", "nx-central-sem-sonda-externa")


class Resposta:
    def __init__(self, status=200, corpo="{}"):
        self.status, self._corpo = status, corpo

    def read(self):
        return self._corpo.encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def abridor(existentes, chamadas):
    def abrir(req, timeout=30):
        chamadas.append((req.get_method(), req.full_url, dict(req.header_items()), req.data))
        if req.get_method() == "GET":
            uid = req.full_url.rsplit("/", 1)[1]
            if uid not in existentes:
                raise urllib.error.HTTPError(req.full_url, 404, "nao existe", {}, io.BytesIO(b"{}"))
        return Resposta()
    return abrir


class RegrasVersionadasTest(unittest.TestCase):
    def setUp(self):
        self.regras = {r["uid"]: r for r in a.carregar_regras()}

    def test_as_sete_regras_estao_no_repositorio(self):
        self.assertEqual(set(self.regras), UIDS)

    def test_pasta_grupo_e_datasource(self):
        for uid, r in self.regras.items():
            self.assertEqual(r["folderUID"], "nextec-alertas", uid)
            self.assertEqual(r["ruleGroup"], "Disponibilidade", uid)
            self.assertIn("prometheus_nextec", json.dumps(r["data"]), uid)

    def test_aviso_so_para_um_lado_e_alerta_para_os_dois(self):
        self.assertEqual(self.regras["nx-site-fora"]["labels"]["severity"], "warning")
        self.assertEqual(self.regras["nx-site-fora"]["labels"]["nivel"], "Alerta")
        for uid in ("nx-site-inacessivel-so-dentro", "nx-site-inacessivel-so-fora", "nx-site-sem-sonda-externa",
                    "nx-central-sem-sonda-externa"):
            self.assertEqual(self.regras[uid]["labels"]["nivel"], "Aviso", uid)
            self.assertEqual(self.regras[uid]["labels"]["severity"], "info", uid)

    def test_for_de_5_minutos_nas_regras_de_site(self):
        for uid in ("nx-site-fora", "nx-site-inacessivel-so-dentro", "nx-site-inacessivel-so-fora", "nx-site-sem-sonda-externa",
                    "nx-central-sem-sonda-externa"):
            self.assertEqual(self.regras[uid]["for"], "5m", uid)

    def test_regras_gerais_ignoram_o_que_e_medido_de_fora(self):
        for uid in ("nx-servico-monitorado-fora", "nx-servico-monitorado-lento"):
            texto = json.dumps(self.regras[uid]["data"])
            self.assertIn("blackbox_externo|controle_externo", texto, uid)

    def test_site_fora_exige_as_duas_sondas(self):
        texto = json.dumps(self.regras["nx-site-fora"]["data"])
        self.assertIn("blackbox_externo", texto)
        self.assertIn('externo=\\"sim\\"', texto)

    def test_site_fora_nao_dispara_sem_a_sonda_externa_medindo(self):
        # Sem amostra externa (site recusado pelo gerador, sonda que não subiu) a sonda interna sozinha não vira "Site fora".
        expr = self.regras["nx-site-fora"]["data"][0]["model"]["expr"]
        self.assertNotIn("unless", expr)
        self.assertNotIn(" or ", expr)
        self.assertNotIn("last_over_time", expr)
        self.assertIn("controle_externo", expr)
        self.assertEqual(expr.count("blackbox_externo"), 2)

    def test_cobertura_externa_ausente_e_um_aviso_a_parte(self):
        regra = self.regras["nx-site-sem-sonda-externa"]
        expr = regra["data"][0]["model"]["expr"]
        self.assertIn("unless on(cliente, host)", expr)
        self.assertIn('last_over_time(probe_success{origem=\"blackbox_externo\"}[15m])'.replace('\\"', '"'), expr)
        self.assertEqual(regra["labels"]["natureza"], "estado")
        self.assertNotIn("id", regra)  # regra nova: o Grafana atribui o id no POST

    def test_parenteses_das_expressoes_batem(self):
        for uid, r in self.regras.items():
            expr = r["data"][0]["model"]["expr"]
            nivel = 0
            for c in expr:
                nivel += (c == "(") - (c == ")")
                self.assertGreaterEqual(nivel, 0, uid)
            self.assertEqual(nivel, 0, uid)

    def test_toda_regra_tem_chave_para_o_chamado(self):
        for uid, r in self.regras.items():
            self.assertIn("chave", r["annotations"], uid)

    def test_sem_segredo_nos_arquivos(self):
        for caminho in os.listdir(os.path.join(AQUI, "..", "regras")):
            with open(os.path.join(AQUI, "..", "regras", caminho), encoding="utf-8") as arq:
                self.assertIsNone(re.search(r"(?i)password|bearer |api[_-]?key|secret", arq.read()), caminho)


class ControleExternoTest(unittest.TestCase):
    """A central só é confiável para atribuir indisponibilidade quando algum controle externo tem sucesso recente."""

    def setUp(self):
        self.regras = {r["uid"]: r for r in a.carregar_regras()}

    def expr(self, uid):
        return self.regras[uid]["data"][0]["model"]["expr"]

    def test_mesmo_criterio_de_sucesso_recente_nas_tres_regras(self):
        for uid in REGRAS_QUE_DEPENDEM_DO_CONTROLE:
            self.assertEqual(self.expr(uid).count(CONTROLE_SAUDAVEL), 1, uid)

    def test_nenhuma_regra_usa_o_controle_sem_exigir_amostra_recente(self):
        for uid in self.regras:
            sem_criterio = self.expr(uid).replace(CONTROLE_SAUDAVEL, "")
            self.assertNotIn("controle_externo", sem_criterio.replace("blackbox_externo|controle_externo", ""), uid)

    def test_um_controle_basta_e_nenhum_e_citado_pelo_nome(self):
        for uid in REGRAS_QUE_DEPENDEM_DO_CONTROLE:
            self.assertNotIn("controle_google", self.expr(uid), uid)
            self.assertNotIn("controle_cloudflare", self.expr(uid), uid)
            self.assertIn("max((probe_success", self.expr(uid), uid)  # algum controle, não todos

    def test_aviso_da_central_cobre_zero_e_ausencia_de_amostras(self):
        # "vector(1) unless <controle saudável>": dispara com todos os controles em 0, com as séries
        # sumidas ou com amostra velha, e encerra quando um controle volta a ter sucesso recente.
        regra = self.regras["nx-central-sem-sonda-externa"]
        self.assertIn("vector(1) unless on() " + CONTROLE_SAUDAVEL, self.expr("nx-central-sem-sonda-externa"))
        self.assertEqual(regra["labels"]["nivel"], "Aviso")
        self.assertEqual(regra["labels"]["severity"], "info")
        self.assertEqual(regra["keep_firing_for"], "0s")
        self.assertEqual(regra["noDataState"], "OK")
        self.assertNotIn("id", regra)

    def test_aviso_da_central_e_unico_e_nao_e_por_site(self):
        expr = self.expr("nx-central-sem-sonda-externa")
        self.assertNotIn("by (cliente", expr)
        for rotulo in ("cliente", "host", "item"):
            self.assertIn('label_replace(', expr)
            self.assertRegex(expr, r'"%s", "[^"$]+", "", ""' % rotulo)  # rótulo fixo: uma única instância
        self.assertIn("{{ $labels.item }}", self.regras["nx-central-sem-sonda-externa"]["annotations"]["chave"])

    def test_site_fora_nao_usa_o_formato_antigo_do_controle(self):
        for uid in REGRAS_QUE_DEPENDEM_DO_CONTROLE:
            self.assertNotIn('max(probe_success{origem="controle_externo"}) == 1', self.expr(uid), uid)


@unittest.skipUnless(os.environ.get("PROMTOOL") or shutil.which("promtool"), "promtool não encontrado (defina PROMTOOL)")
class ExpressoesNoPrometheusTest(unittest.TestCase):
    """Roda as expressões versionadas no motor do Prometheus (promtool test rules) com séries de exemplo."""

    INTERNA = 'probe_success{externo="sim",cliente="c",host="s",origem="blackbox",tipo="site"}'
    EXTERNA = 'probe_success{cliente="c",host="s",origem="blackbox_externo",tipo="site"}'
    GOOGLE = 'probe_success{host="controle_google",origem="controle_externo",tipo="site"}'
    CLOUDFLARE = 'probe_success{host="controle_cloudflare",origem="controle_externo",tipo="site"}'
    SITE = '{cliente="c",host="s",item="s"}'
    CENTRAL = '{cliente="nextec",host="nxt-srv-app01",item="sonda_externa"}'

    def setUp(self):
        self.regras = {r["uid"]: r for r in a.carregar_regras()}

    def _rodar(self, series, uid, esperado_por_minuto):
        """series: {seletor: valores}; esperado_por_minuto: {minuto: rótulos do alerta ou None}."""
        expr = self.regras[uid]["data"][0]["model"]["expr"]
        testes = []
        for minuto, rotulos in sorted(esperado_por_minuto.items()):
            item = {"expr": expr, "eval_time": "%dm" % minuto}
            if rotulos:
                item["exp_samples"] = [{"labels": rotulos, "value": 1}]
            testes.append(item)
        doc = {"evaluation_interval": "30s", "tests": [{
            "interval": "30s",
            "input_series": [{"series": k, "values": v} for k, v in series.items()],
            "promql_expr_test": testes}]}
        with tempfile.TemporaryDirectory() as pasta:
            caminho = os.path.join(pasta, "teste.yml")
            with open(caminho, "w", encoding="utf-8") as arq:
                arq.write(json.dumps(doc))  # JSON é YAML válido
            proc = subprocess.run([os.environ.get("PROMTOOL") or "promtool", "test", "rules", caminho],
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def _site(self, controles, esperado):
        series = {self.INTERNA: "0x40", self.EXTERNA: "0x40"}
        series.update(controles)
        self._rodar(series, "nx-site-fora", esperado)

    def test_site_fora_elegivel_depois_dos_5_minutos_com_controle_saudavel(self):
        self._site({self.GOOGLE: "1x40"}, {10: self.SITE, 15: self.SITE, 20: self.SITE})

    def test_um_controle_saudavel_basta(self):
        self._site({self.GOOGLE: "0x40", self.CLOUDFLARE: "1x40"}, {10: self.SITE, 20: self.SITE})

    def test_proxy_fora_com_todas_as_sondas_em_zero_nao_atribui_site_fora(self):
        self._site({self.GOOGLE: "0x40", self.CLOUDFLARE: "0x40"}, {10: None, 20: None})

    def test_controles_sem_amostra_nao_atribuem_site_fora(self):
        self._site({}, {10: None, 20: None})

    def test_controle_com_amostra_velha_nao_conta(self):
        # última amostra em 5 min; aos 8 min já passou de 150 s, mesmo dentro da janela de 5 min do Prometheus
        self._site({self.GOOGLE: "1x10 _x30"}, {5: self.SITE, 8: None, 12: None})

    def test_so_de_fora_tambem_depende_do_controle(self):
        series = {self.INTERNA: "1x40", self.EXTERNA: "0x40", self.GOOGLE: "1x40"}
        self._rodar(series, "nx-site-inacessivel-so-fora", {10: self.SITE, 20: self.SITE})
        series[self.GOOGLE] = "0x40"
        self._rodar(series, "nx-site-inacessivel-so-fora", {10: None, 20: None})

    def test_central_avisa_com_todos_os_controles_em_zero(self):
        self._rodar({self.GOOGLE: "0x40", self.CLOUDFLARE: "0x40"}, "nx-central-sem-sonda-externa", {10: self.CENTRAL, 20: self.CENTRAL})

    def test_central_avisa_quando_as_amostras_somem_e_encerra_quando_um_controle_volta(self):
        series = {self.GOOGLE: "1x10 _x10 1x20"}
        self._rodar(series, "nx-central-sem-sonda-externa", {5: None, 9: self.CENTRAL, 14: self.CENTRAL, 18: None})

    def test_central_saudavel_com_um_controle_basta(self):
        self._rodar({self.GOOGLE: "0x40", self.CLOUDFLARE: "1x40"}, "nx-central-sem-sonda-externa", {10: None, 20: None})

    def test_central_avisa_sem_nenhuma_serie(self):
        self._rodar({self.INTERNA: "0x40"}, "nx-central-sem-sonda-externa", {10: self.CENTRAL})


class AplicacaoTest(unittest.TestCase):
    AMB = {"GRAFANA_URL": "https://grafana.teste", "GRAFANA_USER": "u", "GRAFANA_PASSWORD": "s"}

    def test_simulacao_nao_grava(self):
        chamadas = []
        codigo = a.principal([], self.AMB, abridor({"nx-site-fora"}, chamadas))
        self.assertEqual(codigo, 0)
        self.assertEqual({c[0] for c in chamadas}, {"GET"})

    def test_aplicar_atualiza_o_que_existe_e_cria_o_que_falta(self):
        chamadas = []
        a.principal(["--aplicar"], self.AMB, abridor({"nx-site-fora", "nx-servico-monitorado-fora"}, chamadas))
        puts = {c[1].rsplit("/", 1)[1] for c in chamadas if c[0] == "PUT"}
        posts = [c for c in chamadas if c[0] == "POST"]
        self.assertEqual(puts, {"nx-site-fora", "nx-servico-monitorado-fora"})
        self.assertEqual(len(posts), len(UIDS) - 2)
        for c in chamadas:
            if c[0] in ("PUT", "POST"):
                self.assertEqual(c[2].get("X-disable-provenance"), "true")
        self.assertFalse([c for c in chamadas if "rule-groups" in c[1]], "nunca gravar o grupo inteiro")

    def test_sem_credencial_para(self):
        with self.assertRaises(SystemExit):
            a.principal([], {}, abridor(set(), []))

    def test_token_tem_prioridade(self):
        self.assertTrue(a.cabecalho_autenticacao({"GRAFANA_TOKEN": "t", "GRAFANA_USER": "u", "GRAFANA_PASSWORD": "s"})["Authorization"].startswith("Bearer "))

    def test_nome_do_arquivo_tem_que_ser_o_uid(self):
        import tempfile
        with tempfile.TemporaryDirectory() as pasta:
            regra = {c: 1 for c in a.CAMPOS_OBRIGATORIOS}
            regra["uid"] = "outro"
            with open(os.path.join(pasta, "x.json"), "w", encoding="utf-8") as arq:
                json.dump(regra, arq)
            with self.assertRaises(ValueError):
                a.carregar_regras(pasta)


if __name__ == "__main__":
    unittest.main()