"""Login com consulta parametrizada e senha guardada como hash (scrypt).

Por que este arquivo substitui a versão original:
- A query original montava o SQL com f-string, permitindo autenticação por
  injeção SQL (ex.: usuário "' OR '1'='1' --"). Agora os valores são passados
  como parâmetros (:), e o driver os trata como dados, nunca como SQL.
- A senha não é comparada em texto puro: a tabela guarda um hash scrypt com
  salt aleatório por usuário, e a comparação usa hmac.compare_digest.
- A resposta é genérica, para não revelar se o usuário existe.

Formato armazenado: scrypt$N$r$p$salt_hex$hash_hex

Migração necessária: senhas antigas em texto puro precisam ser convertidas
para o formato acima antes de ativar este código (veja a nota de migração).
"""

import hashlib
import hmac
import os
import sqlite3

DB_PATH = "banco_de_dados.db"

# Parâmetros do scrypt: deve custar ~100 ms ou mais por tentativa de login
# (o tempo varia com a máquina; o objetivo é tornar a tentativa cara).
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32

MAX_USERNAME_LEN = 256
MAX_PASSWORD_LEN = 1024


def criar_hash(senha: str) -> str:
    """Devolve a representação persistida de uma senha (salt aleatório por usuário)."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        senha.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


# Hash usado quando o usuário não existe: mantém o custo de CPU semelhante ao
# de um login real, para o tempo de resposta não servir de oráculo.
_DUMMY_HASH = criar_hash(os.urandom(16).hex())


def _verificar_senha(senha: str, armazenada: str) -> bool:
    """Compara a senha informada com o hash armazenado, em tempo constante."""
    try:
        algoritmo, n, r, p, salt_hex, hash_hex = armazenada.split("$")
        if algoritmo != "scrypt":
            return False
        digest = hashlib.scrypt(
            senha.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(bytes.fromhex(hash_hex)),
        )
    except (ValueError, TypeError, AttributeError):
        return False
    return hmac.compare_digest(digest.hex(), hash_hex)


def fazer_login(usuario: str, senha: str) -> str:
    # Validação mínima de entrada: evita valores absurdos e tipos inesperados.
    # Isso NÃO é a defesa contra SQL injection (a parametrização é); só
    # limita custo e entrada malformada.
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return "Acesso negado"
    if not usuario or not senha:
        return "Acesso negado"
    if len(usuario) > MAX_USERNAME_LEN or len(senha) > MAX_PASSWORD_LEN:
        return "Acesso negado"

    # Parâmetros: o driver caracteriza os valores, então o conteúdo de
    # 'usuario' e 'senha' nunca é interpretado como SQL.
    conn = sqlite3.connect(DB_PATH)
    try:
        linha = conn.execute(
            "SELECT password FROM usuarios WHERE username = ?",
            (usuario,),
        ).fetchone()
    finally:
        conn.close()

    if linha is None:
        # Custa o mesmo que um login válido em hash, sem revelar existência.
        _verificar_senha(senha, _DUMMY_HASH)
        return "Acesso negado"

    if not _verificar_senha(senha, linha[0]):
        return "Acesso negado"

    return "Acesso concedido"