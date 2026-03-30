"""
TechShop - Módulo: Hashing seguro de contraseñas
=================================================
Las contraseñas NUNCA deben cifrarse — deben hashearse con una función
de hash lenta y con salt. Este módulo demuestra la implementación correcta.

Método: PBKDF2-HMAC-SHA256 (estándar NIST SP 800-132)
Alternativa: bcrypt / Argon2id (más recomendado actualmente)
Estándar: OWASP Password Storage Cheat Sheet
"""

import hashlib
import hmac
import secrets
import base64


class PasswordHasher:
    """
    Implementa hashing seguro de contraseñas con PBKDF2-HMAC-SHA256.
    Usa salt único por usuario y número de iteraciones elevado.
    """

    HASH_ALGORITHM = "sha256"
    ITERATIONS = 600_000      # OWASP 2023 — aumentar cada 2 años
    SALT_LENGTH = 32          # 256 bits
    KEY_LENGTH = 32           # 256 bits

    def hash_password(self, password: str) -> dict:
        """
        Genera un hash seguro con salt aleatorio.

        Returns:
            dict con: hash (base64), salt (base64), iterations, algorithm
        """
        salt = secrets.token_bytes(self.SALT_LENGTH)
        key = hashlib.pbkdf2_hmac(
            hash_name=self.HASH_ALGORITHM,
            password=password.encode('utf-8'),
            salt=salt,
            iterations=self.ITERATIONS,
            dklen=self.KEY_LENGTH
        )

        return {
            "hash": base64.b64encode(key).decode(),
            "salt": base64.b64encode(salt).decode(),
            "iterations": self.ITERATIONS,
            "algorithm": f"PBKDF2-HMAC-{self.HASH_ALGORITHM.upper()}"
        }

    def verify_password(self, password: str, stored: dict) -> bool:
        """
        Verifica una contraseña contra el hash almacenado.
        Usa hmac.compare_digest para prevenir timing attacks.
        """
        salt = base64.b64decode(stored["salt"])
        stored_hash = base64.b64decode(stored["hash"])

        computed = hashlib.pbkdf2_hmac(
            hash_name=self.HASH_ALGORITHM,
            password=password.encode('utf-8'),
            salt=salt,
            iterations=stored["iterations"],
            dklen=self.KEY_LENGTH
        )

        # compare_digest previene ataques de temporización
        return hmac.compare_digest(computed, stored_hash)


def demo_hashing():
    print("\n" + "=" * 65)
    print("  TECHSHOP — HASHING SEGURO DE CONTRASEÑAS (PBKDF2)")
    print("=" * 65)

    hasher = PasswordHasher()
    contraseña = "MiContraseña$Segura2024"

    print(f"\n[REGISTRO] Contraseña original : '{contraseña}'")
    resultado = hasher.hash_password(contraseña)
    print(f"  Hash almacenado  : {resultado['hash']}")
    print(f"  Salt único       : {resultado['salt'][:20]}...")
    print(f"  Iteraciones      : {resultado['iterations']:,}")
    print(f"  Algoritmo        : {resultado['algorithm']}")
    print(f"  [OK] Solo el hash se guarda en BD — la contraseña original nunca")

    print(f"\n[LOGIN] Verificando contraseña correcta...")
    ok = hasher.verify_password(contraseña, resultado)
    print(f"  Resultado: {'ACCESO PERMITIDO' if ok else 'ACCESO DENEGADO'}")

    print(f"\n[ATAQUE] Intentando con contraseña incorrecta...")
    fail = hasher.verify_password("contraseña_incorrecta", resultado)
    print(f"  Resultado: {'ACCESO PERMITIDO' if fail else 'ACCESO DENEGADO'}")

    print("\n[COMPARACIÓN] Por qué NO usar MD5/SHA1 sin salt:")
    password_simple = "password123"
    md5_hash = hashlib.md5(password_simple.encode()).hexdigest()
    sha1_hash = hashlib.sha1(password_simple.encode()).hexdigest()
    print(f"  MD5('password123')  = {md5_hash}  ← en tablas rainbow")
    print(f"  SHA1('password123') = {sha1_hash}  ← en tablas rainbow")
    print(f"  PBKDF2 con salt     = (único, irreproducible sin el salt)")


if __name__ == "__main__":
    demo_hashing()
