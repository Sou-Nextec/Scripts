"""Testes do publicar-versao.py: senha da chave privada pela variável de ambiente.

Sem a variável o openssl pede a senha no terminal (não funciona no ISE). Com ela,
o openssl recebe "-passin env:NEXTEC_ATUALIZADOR_SENHA" e a senha nunca aparece
na linha de comando.

Uso: python3 Alloy/testes/atualizador-publicar-senha.testes.py
"""
import importlib.util
import os
import sys
import unittest

CAMINHO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "atualizador", "publicar-versao.py")
spec = importlib.util.spec_from_file_location("publicar_versao", CAMINHO)
modulo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modulo)


class SenhaOpenssl(unittest.TestCase):
    def tearDown(self):
        os.environ.pop(modulo.SENHA_ENV, None)

    def test_sem_variavel_pede_no_terminal(self):
        os.environ.pop(modulo.SENHA_ENV, None)
        self.assertEqual(modulo.senha_openssl(), [])

    def test_com_variavel_usa_passin_env(self):
        os.environ[modulo.SENHA_ENV] = "segredo-de-teste"
        args = modulo.senha_openssl()
        self.assertEqual(args, ["-passin", "env:NEXTEC_ATUALIZADOR_SENHA"])
        self.assertNotIn("segredo-de-teste", " ".join(args))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
