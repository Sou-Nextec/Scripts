"""Testes do espelho do instalador (https://noc.nex.tec.br/instalador).

O cliente só libera o noc.nex.tec.br: instalador, módulos SNMP, coleta,
atualizador, manifesto e binários do Alloy saem do espelho, não do GitHub.
Estes testes impedem a volta do GitHub nos arquivos que rodam no cliente e
cobrem os endereços, a conferência do espelho antes de assinar e o envio.

Uso: python3 Alloy/testes/espelho-instalador.testes.py
"""
import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest

RAIZ = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
ALLOY = os.path.join(RAIZ, "Alloy")
ESPELHO_PASTA = os.path.join(ALLOY, "central", "espelho")
NOC = "https://noc.nex.tec.br/instalador"


def carregar(nome, caminho):
    spec = importlib.util.spec_from_file_location(nome, caminho)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


espelho = carregar("espelho", os.path.join(ALLOY, "atualizador", "espelho.py"))
publicar = carregar("publicar_versao", os.path.join(ALLOY, "atualizador", "publicar-versao.py"))


def ler(*partes):
    with open(os.path.join(ALLOY, *partes), encoding="utf-8-sig") as f:
        return f.read()


ARQUIVOS_DO_CLIENTE = [
    ("install-nextec-monitoring-windows-v2.ps1",),
    ("install-nextec-monitoring-linux-v2.sh",),
    ("coleta-complementar", "coleta-complementar.ps1"),
    ("coleta-complementar", "coleta-complementar.py"),
    ("atualizador", "nextec-atualizador.ps1"),
    ("atualizador", "nextec-atualizador.py"),
]


class SemGitHubNoCliente(unittest.TestCase):
    def test_arquivos_do_cliente_nao_baixam_do_github(self):
        for partes in ARQUIVOS_DO_CLIENTE:
            texto = ler(*partes)
            for proibido in ("raw.githubusercontent.com", "github.com/grafana", "github.com/Sou-Nextec"):
                self.assertNotIn(proibido, texto, "{} ainda usa {}".format("/".join(partes), proibido))

    def test_publicador_nao_monta_url_do_github_para_o_cliente(self):
        texto = ler("atualizador", "publicar-versao.py")
        self.assertNotIn("raw.githubusercontent.com", texto)
        self.assertIn("espelho.url_arquivo(", texto)
        self.assertIn("espelho.url_alloy(", texto)

    def test_manifesto_padrao_dos_atualizadores_e_o_do_espelho(self):
        alvo = NOC + "/main/Alloy/atualizador/manifesto.json"
        self.assertIn('MANIFESTO_URL_PADRAO = "{}"'.format(alvo), ler("atualizador", "nextec-atualizador.py"))
        self.assertIn('ManifestoUrlPadrao = "{}"'.format(alvo), ler("atualizador", "nextec-atualizador.ps1"))

    def test_instaladores_baixam_o_resto_do_espelho(self):
        win = ler("install-nextec-monitoring-windows-v2.ps1")
        lin = ler("install-nextec-monitoring-linux-v2.sh")
        for texto in (win, lin):
            self.assertIn(NOC + "/main/Alloy/snmp", texto)
            self.assertIn(NOC + "/main/Alloy/coleta-complementar/coleta-complementar.", texto)
            self.assertIn(NOC + "/main/Alloy/atualizador/nextec-atualizador.", texto)
        self.assertIn(NOC + "/windows", win)
        self.assertIn(NOC + "/alloy/latest/alloy-installer-windows-amd64.exe", win)
        # O zip do Linux por versão tem o mesmo caminho que o publicador grava no manifesto.
        self.assertIn(NOC + "/alloy/v${ALLOY_VERSAO}/alloy-linux-${ARCH}.zip", lin)
        self.assertEqual(espelho.url_alloy(NOC, "1.22.0", "alloy-linux-amd64.zip"), NOC + "/alloy/v1.22.0/alloy-linux-amd64.zip")

    def test_ip_publico_consulta_o_noc_antes_dos_terceiros(self):
        for partes in (("install-nextec-monitoring-windows-v2.ps1",), ("install-nextec-monitoring-linux-v2.sh",),
                       ("coleta-complementar", "coleta-complementar.ps1"), ("coleta-complementar", "coleta-complementar.py")):
            texto = ler(*partes)
            self.assertIn(NOC + "/ip", texto, "/".join(partes))
            self.assertLess(texto.index(NOC + "/ip"), texto.index("api.ipify.org"), "/".join(partes))


class Enderecos(unittest.TestCase):
    def test_arquivo_fixado_em_commit(self):
        sha = "a" * 40
        self.assertEqual(espelho.url_arquivo(NOC + "/", sha, "Alloy/x.py"), "{}/arquivos/{}/Alloy/x.py".format(NOC, sha))

    def test_main(self):
        self.assertEqual(espelho.url_main(NOC, "Alloy/atualizador/manifesto.json"), NOC + "/main/Alloy/atualizador/manifesto.json")

    def test_coletar_urls_traz_tudo_que_o_manifesto_manda_baixar(self):
        h = "0" * 64
        manifesto = {
            "linux": {"arquivos": {"instalador": {"url": "u1", "sha256": h}},
                      "alloy_binario": {"amd64": {"url": "u2", "sha256": h}, "arm64": {"url": "u3", "sha256": h}}},
            "windows": {"arquivos": {"coleta": {"url": "u4", "sha256": h}},
                        "alloy": {"versao": "1.22.0", "url": "u5", "sha256": h},
                        "alloy_anterior": {"versao": "1.20.1", "url": "u6", "sha256": h}},
        }
        urls = sorted(i[1] for i in espelho.coletar_urls(manifesto))
        self.assertEqual(urls, ["u1", "u2", "u3", "u4", "u5", "u6"])

    def test_manifesto_do_repositorio_e_legivel(self):
        with open(os.path.join(ALLOY, "atualizador", "manifesto.json"), encoding="utf-8") as f:
            itens = espelho.coletar_urls(json.load(f))
        self.assertGreaterEqual(len(itens), 6)


class Servidor(http.server.BaseHTTPRequestHandler):
    arquivos = {}

    def _responder(self, com_corpo):
        dados = self.arquivos.get(self.path)
        if dados is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        if com_corpo:
            self.wfile.write(dados)

    def do_GET(self):
        self._responder(True)

    def do_HEAD(self):
        self._responder(False)

    def log_message(self, *_args):
        pass


class ConferenciaDoEspelho(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servidor = http.server.HTTPServer(("127.0.0.1", 0), Servidor)
        cls.porta = cls.servidor.server_address[1]
        cls.fio = threading.Thread(target=cls.servidor.serve_forever, daemon=True)
        cls.fio.start()

    @classmethod
    def tearDownClass(cls):
        cls.servidor.shutdown()
        cls.servidor.server_close()
        cls.fio.join(5)

    def url(self, caminho):
        return "http://127.0.0.1:{}{}".format(self.porta, caminho)

    def test_entrega_certa_nao_gera_problema(self):
        corpo = b"conteudo do instalador"
        Servidor.arquivos = {"/arquivos/x/a.py": corpo}
        itens = [("linux/instalador", self.url("/arquivos/x/a.py"), hashlib.sha256(corpo).hexdigest())]
        self.assertEqual(espelho.conferir_urls(itens, rapido=False), [])

    def test_conteudo_diferente_do_manifesto_e_recusado(self):
        Servidor.arquivos = {"/arquivos/x/a.py": b"adulterado"}
        itens = [("linux/instalador", self.url("/arquivos/x/a.py"), hashlib.sha256(b"original").hexdigest())]
        problemas = espelho.conferir_urls(itens, rapido=False)
        self.assertEqual(len(problemas), 1)
        self.assertIn("SHA-256", problemas[0])

    def test_arquivo_que_o_espelho_nao_tem_e_recusado(self):
        Servidor.arquivos = {}
        itens = [("windows/coleta", self.url("/arquivos/x/b.ps1"), "0" * 64)]
        problemas = espelho.conferir_urls(itens, rapido=False)
        self.assertEqual(len(problemas), 1)
        self.assertIn("windows/coleta", problemas[0])

    def test_binario_do_alloy_so_confere_o_cabecalho_quando_pedido(self):
        # Hash errado de propósito: com grandes_so_cabecalho o binário não é baixado inteiro.
        Servidor.arquivos = {"/alloy/v1.22.0/alloy-linux-amd64.zip": b"zip" * 10}
        itens = [("linux/alloy_binario/amd64", self.url("/alloy/v1.22.0/alloy-linux-amd64.zip"), "f" * 64)]
        self.assertEqual(espelho.conferir_urls(itens, rapido=False, grandes_so_cabecalho=True), [])
        self.assertEqual(len(espelho.conferir_urls(itens, rapido=False)), 1)

    def test_rapido_so_confere_que_existe(self):
        Servidor.arquivos = {"/arquivos/x/a.py": b"x"}
        itens = [("a", self.url("/arquivos/x/a.py"), "f" * 64), ("b", self.url("/arquivos/x/b.py"), "f" * 64)]
        problemas = espelho.conferir_urls(itens, rapido=True)
        self.assertEqual(len(problemas), 1)
        self.assertTrue(problemas[0].startswith("b:"))

class EnvioAoEspelho(unittest.TestCase):
    def test_script_do_alloy_confere_sha256_e_so_atualiza_latest_quando_pedido(self):
        nomes = ["alloy-linux-amd64.zip", espelho.ALLOY_WINDOWS]
        com = espelho.script_alloy("/srv/instalador", "1.22.0", nomes, True)
        sem = espelho.script_alloy("/srv/instalador", "1.20.1", nomes, False)
        self.assertIn("set -euo pipefail", com)
        self.assertIn("sha256sum -c", com)
        self.assertIn("/alloy/v1.22.0", com)
        self.assertIn("/alloy/latest", com)
        self.assertNotIn("latest", sem)

    def test_versao_do_alloy_invalida_nao_vira_comando(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                espelho.script_alloy("/srv/instalador", "1.2.3; rm -rf /", ["alloy-linux-amd64.zip"], True)

    def test_controle_envia_o_que_existe_e_apaga_a_pausa_removida(self):
        chamadas = []
        original = espelho.ssh_rodar
        espelho.ssh_rodar = lambda ssh, remoto, entrada=None: chamadas.append((remoto, entrada)) or ""
        try:
            with tempfile.TemporaryDirectory() as pasta:
                for nome in ("manifesto.json", "manifesto.json.sig"):
                    with open(os.path.join(pasta, nome), "wb") as f:
                        f.write(b"dados " + nome.encode())
                feitos = espelho.sincronizar_controle("servidor", "/srv/instalador", pasta)
        finally:
            espelho.ssh_rodar = original
        self.assertEqual(feitos, ["manifesto.json", "manifesto.json.sig", "pausa.json (removido)"])
        self.assertTrue(any("rm -f" in c and "pausa.json" in c for c, _e in chamadas))
        self.assertTrue(any(e == b"dados manifesto.json" for _c, e in chamadas))

    def test_publicador_avisa_quando_o_espelho_esta_desligado(self):
        saida = io.StringIO()
        anterior = os.environ.get("NEXTEC_ESPELHO_SSH")
        os.environ["NEXTEC_ESPELHO_SSH"] = ""
        try:
            with contextlib.redirect_stdout(saida):
                publicar.sincronizar_espelho()
        finally:
            if anterior is None:
                os.environ.pop("NEXTEC_ESPELHO_SSH", None)
            else:
                os.environ["NEXTEC_ESPELHO_SSH"] = anterior
        self.assertIn("NÃO foi atualizado", saida.getvalue())

    def test_falha_do_ssh_nao_derruba_o_publicador_mas_avisa(self):
        carregado = publicar.carregar_espelho()

        def quebra(*_a, **_k):
            raise carregado.ErroEspelho("ssh falhou: sem rota")
        carregado.sincronizar_controle = quebra
        original = publicar.carregar_espelho
        publicar.carregar_espelho = lambda: carregado
        anterior = os.environ.get("NEXTEC_ESPELHO_SSH")
        os.environ["NEXTEC_ESPELHO_SSH"] = "servidor-de-teste"
        saida = io.StringIO()
        try:
            with contextlib.redirect_stdout(saida):
                publicar.sincronizar_espelho()
        finally:
            publicar.carregar_espelho = original
            if anterior is None:
                os.environ.pop("NEXTEC_ESPELHO_SSH", None)
            else:
                os.environ["NEXTEC_ESPELHO_SSH"] = anterior
        self.assertIn("NÃO foi atualizado", saida.getvalue())
        self.assertIn("espelho.py main", saida.getvalue())


class ConfiguracaoDoServidor(unittest.TestCase):
    def ler_espelho(self, nome):
        with open(os.path.join(ESPELHO_PASTA, nome), encoding="utf-8") as f:
            return f.read()

    def test_nginx_rotas_e_cache(self):
        conf = self.ler_espelho("nginx.conf")
        self.assertIn("location = /ip", conf)
        self.assertIn("$http_cf_connecting_ip", conf)
        self.assertRegex(conf, r"location \^~ /alloy/latest/ \{\s+add_header Cache-Control \"no-cache\"")
        self.assertRegex(conf, r"location ~ \^/\(arquivos\|alloy\)/ \{\s+add_header Cache-Control \"public, max-age=31536000, immutable\"")
        self.assertRegex(conf, r"location /main/ \{\s+add_header Cache-Control \"no-cache\"")
        self.assertIn("autoindex off", conf)
        self.assertIn("location / { return 404; }", conf)

    def test_rotas_do_nginx_cobrem_o_que_os_clientes_pedem(self):
        conf = self.ler_espelho("nginx.conf")
        self.assertIn("try_files /main/Alloy/install-nextec-monitoring-windows-v2.ps1", conf)
        self.assertIn("try_files /main/Alloy/install-nextec-monitoring-linux-v2.sh", conf)

    def test_compose_sem_porta_publicada_e_somente_leitura(self):
        compose = self.ler_espelho("docker-compose.yml")
        self.assertIsNone(re.search(r"(?m)^\s+ports:", compose))
        self.assertIn("read_only: true", compose)
        self.assertIn("/srv/instalador:/usr/share/nginx/html:ro", compose)
        self.assertIn("proxy_nextec", compose)
        self.assertIn("cap_drop", compose)

    def test_npm_encaminha_so_leitura_para_o_container(self):
        npm = self.ler_espelho("npm-advanced.conf")
        self.assertIn("proxy_pass http://instalador_nextec:8080/;", npm)
        self.assertIn("limit_except GET HEAD { deny all; }", npm)
        self.assertIn("return 302 https://noc.nex.tec.br/instalador/windows;", npm)
        self.assertIn("return 302 https://noc.nex.tec.br/instalador/linux;", npm)


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)