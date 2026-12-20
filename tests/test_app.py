"""Testes de segurança do login em agent/app.py.

Cobrem dois riscos distintos:
1. a autenticação não pode ser burlada por injeção SQL;
2. o login continua funcionando para credenciais legítimas.

Executar:  python -m unittest discover -s tests -v
Também funciona com pytest:  pytest tests
"""

import os
import sqlite3
import sys
import tempfile
import unittest

AGENT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "agent"))
sys.path.insert(0, AGENT_DIR)

import app  # noqa: E402

USUARIOS = {
    "alice": "Senha-Forte-123",
    "bob": "Outra-Senha-456",
    # Caracteres especiais legítimos: a parametrização não pode quebrar isso.
    "o'brien": "senha' com 'aspas",
}

# Payloads que exploravam a concatenação de strings no código original.
PAYLOADS = [
    ("' OR '1'='1' --", "qualquer"),
    ("admin' --", "qualquer"),
    ("alice' --", "qualquer"),
    ("' OR 1=1 LIMIT 1 --", "qualquer"),
    ("' UNION SELECT 1,'x','x' --", "qualquer"),
    ("alice", "' OR '1'='1' --"),
    ("alice' OR '1'='1", "' OR '1'='1' --"),
    ("' OR username LIKE '%", "x"),
    ("' OR password LIKE '%", "x"),
    ("' OR 1=1 --", "x"),
    ("'; DROP TABLE usuarios; --", "x"),
    ("alice'; --", "x"),
]


class LoginSecurityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "banco_de_dados.db")
        app.DB_PATH = self.db_path
        self._criar_bd()

    def tearDown(self):
        self._tmp.cleanup()

    def _criar_bd(self):
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "CREATE TABLE usuarios ("
                "id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)"
            )
            for usuario, senha in USUARIOS.items():
                conn.execute(
                    "INSERT INTO usuarios (username, password) VALUES (?, ?)",
                    (usuario, app.criar_hash(senha)),
                )
            conn.commit()
        finally:
            conn.close()

    def _qtd_usuarios(self):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]
        finally:
            conn.close()

    def test_senha_nao_e_armazenada_em_texto_puro(self):
        conn = sqlite3.connect(self.db_path)
        try:
            armazenadas = dict(conn.execute("SELECT username, password FROM usuarios"))
        finally:
            conn.close()

        for usuario, senha in USUARIOS.items():
            with self.subTest(usuario=usuario):
                hash_armazenado = armazenadas[usuario]
                self.assertNotEqual(hash_armazenado, senha)
                self.assertNotIn(senha, hash_armazenado)
                self.assertTrue(hash_armazenado.startswith("scrypt$"))
                self.assertEqual(len(hash_armazenado.split("$")), 6)

    def test_salt_e_unico_por_usuario(self):
        conn = sqlite3.connect(self.db_path)
        try:
            # Mesma senha, usuário diferente: os hashes precisam diferir.
            conn.execute(
                "INSERT INTO usuarios (username, password) VALUES (?, ?)",
                ("carol", app.criar_hash(USUARIOS["alice"])),
            )
            conn.commit()
            hashes = dict(conn.execute("SELECT username, password FROM usuarios"))
        finally:
            conn.close()

        self.assertNotEqual(hashes["alice"], hashes["carol"])

    # -- caminho feliz -----------------------------------------------------

    def test_login_com_credenciais_corretas(self):
        for usuario, senha in USUARIOS.items():
            with self.subTest(usuario=usuario):
                self.assertEqual(app.fazer_login(usuario, senha), "Acesso concedido")

    def test_login_com_caracteres_especiais_no_nome_e_senha(self):
        self.assertEqual(
            app.fazer_login("o'brien", "senha' com 'aspas"), "Acesso concedido"
        )

    # -- falhas legítimas ---------------------------------------------------

    def test_senha_errada_e_negada(self):
        self.assertEqual(app.fazer_login("alice", "senha-errada"), "Acesso negado")

    def test_usuario_inexistente_e_negado(self):
        self.assertEqual(app.fazer_login("ninguem", "qualquer"), "Acesso negado")

    def test_campos_vazios_sao_negados(self):
        self.assertEqual(app.fazer_login("", ""), "Acesso negado")
        self.assertEqual(app.fazer_login("alice", ""), "Acesso negado")
        self.assertEqual(app.fazer_login("", "Senha-Forte-123"), "Acesso negado")

    # -- injeção SQL --------------------------------------------------------

    def test_injecao_sql_nao_concede_acesso(self):
        for usuario, senha in PAYLOADS:
            with self.subTest(usuario=usuario, senha=senha):
                self.assertEqual(
                    app.fazer_login(usuario, senha), "Acesso negado",
                    f"payload aceito: {usuario!r}/{senha!r}",
                )

    def test_payloads_nao_alteram_o_banco(self):
        for usuario, senha in PAYLOADS:
            app.fazer_login(usuario, senha)
        self.assertEqual(self._qtd_usuarios(), len(USUARIOS))

    def test_payload_com_stacked_query_nao_apaga_tabela(self):
        # sqlite3.execute rejeita múltiplas statements; o teste garante que
        # isso não vire falha inesperada nem destrutivo se o driver mudar.
        app.fazer_login("'; DROP TABLE usuarios; --", "x")
        self.assertEqual(self._qtd_usuarios(), len(USUARIOS))

    # -- prova da regressão -------------------------------------------------

    def test_versao_original_estava_vulneravel(self):
        """Garante que este teste detecta a falha se o código voltar a concatenar SQL."""

        def versao_vulneravel(usuario, senha):
            conn = sqlite3.connect(self.db_path)
            try:
                query = (
                    "SELECT * FROM usuarios "
                    f"WHERE username = '{usuario}' AND password = '{senha}'"
                )
                return conn.execute(query).fetchone() is not None
            finally:
                conn.close()

        self.assertTrue(versao_vulneravel("' OR '1'='1' --", "qualquer"))
        self.assertFalse(versao_vulneravel("alice", "senha-errada"))


if __name__ == "__main__":
    unittest.main()