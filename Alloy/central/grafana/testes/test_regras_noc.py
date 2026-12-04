# -*- coding: utf-8 -*-
import importlib.util
import io
import json
import os
import re
import unittest
import urllib.error
from unittest import mock

AQUI = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("aplicar_regras_noc", os.path.join(AQUI, "..", "aplicar-regras-noc.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

UIDS = {"nx-servico-monitorado-fora", "nx-servico-monitorado-lento", "nx-site-fora",
        "nx-site-inacessivel-so-dentro", "nx-site-inacessivel-so-fora", "nx-site-sem-sonda-externa"}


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

    def test_as_seis_regras_estao_no_repositorio(self):
        self.assertEqual(set(self.regras), UIDS)

    def test_pasta_grupo_e_datasource(self):
        for uid, r in self.regras.items():
            self.assertEqual(r["folderUID"], "nextec-alertas", uid)
            self.assertEqual(r["ruleGroup"], "Disponibilidade", uid)
            self.assertIn("prometheus_nextec", json.dumps(r["data"]), uid)

    def test_aviso_so_para_um_lado_e_alerta_para_os_dois(self):
        self.assertEqual(self.regras["nx-site-fora"]["labels"]["severity"], "warning")
        self.assertEqual(self.regras["nx-site-fora"]["labels"]["nivel"], "Alerta")
        for uid in ("nx-site-inacessivel-so-dentro", "nx-site-inacessivel-so-fora", "nx-site-sem-sonda-externa"):
            self.assertEqual(self.regras[uid]["labels"]["nivel"], "Aviso", uid)
            self.assertEqual(self.regras[uid]["labels"]["severity"], "info", uid)

    def test_for_de_5_minutos_nas_regras_de_site(self):
        for uid in ("nx-site-fora", "nx-site-inacessivel-so-dentro", "nx-site-inacessivel-so-fora", "nx-site-sem-sonda-externa"):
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