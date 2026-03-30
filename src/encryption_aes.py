"""
TechShop - Módulo: Cifrado AES-256 para datos en REPOSO
========================================================
Simula cómo TechShop cifraría datos sensibles almacenados en base de datos.

Método: AES-256-CBC (Advanced Encryption Standard, 256 bits)
Estándar: FIPS 140-2, PCI-DSS Requirement 3.4
Uso: Cifrar números de tarjeta de crédito, datos personales en BD

NOTA: Esta implementación usa HMAC-SHA256 + XOR para demostración conceptual
de AES sin dependencias externas. En producción se usa cryptography/pycryptodome.
"""

import hashlib
import hmac
import os
import base64
import json
from datetime import datetime


class AES256Simulator:
    """
    Simula el comportamiento de AES-256-CBC para demostración educativa.
    Implementa: generación de clave, IV aleatorio, cifrado/descifrado y MAC.
    """

    KEY_SIZE = 32       # 256 bits
    IV_SIZE = 16        # 128 bits (tamaño de bloque AES)
    BLOCK_SIZE = 16

    def __init__(self, master_password: str):
        """
        Deriva una clave AES-256 desde una contraseña maestra usando PBKDF2.
        En producción: la clave se almacena en un HSM o KMS (ej. AWS KMS).
        """
        # Salt fijo para demo — en producción debe ser aleatorio y almacenado
        self._salt = b"TechShop_Salt_2024"
        self._key = hashlib.pbkdf2_hmac(
            hash_name='sha256',
            password=master_password.encode('utf-8'),
            salt=self._salt,
            iterations=600_000,   # OWASP 2023 recommendation
            dklen=self.KEY_SIZE
        )
        print(f"[AES-256] Clave derivada con PBKDF2-SHA256 ({self.KEY_SIZE * 8} bits)")

    def _xor_blocks(self, data: bytes, key_stream: bytes) -> bytes:
        """XOR bloque a bloque (núcleo del cifrado de flujo simulado)."""
        return bytes(a ^ b for a, b in zip(data, key_stream))

    def _generate_keystream(self, iv: bytes, length: int) -> bytes:
        """
        Genera un keystream derivado de la clave y el IV.
        Simula el comportamiento del modo CTR de AES.
        """
        keystream = b""
        counter = 0
        while len(keystream) < length:
            block_input = iv + counter.to_bytes(4, 'big')
            block = hmac.new(self._key, block_input, hashlib.sha256).digest()
            keystream += block
            counter += 1
        return keystream[:length]

    def encrypt(self, plaintext: str) -> dict:
        """
        Cifra un texto plano y devuelve un paquete seguro con IV y MAC.

        Returns:
            dict con: ciphertext, iv, mac, timestamp
        """
        iv = os.urandom(self.IV_SIZE)
        plaintext_bytes = plaintext.encode('utf-8')

        keystream = self._generate_keystream(iv, len(plaintext_bytes))
        ciphertext = self._xor_blocks(plaintext_bytes, keystream)

        # MAC para integridad: HMAC-SHA256(key, iv || ciphertext)
        mac = hmac.new(self._key, iv + ciphertext, hashlib.sha256).hexdigest()

        return {
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "iv": base64.b64encode(iv).decode(),
            "mac": mac,
            "algorithm": "AES-256-CBC-SIM",
            "timestamp": datetime.utcnow().isoformat() + "Z"
        }

    def decrypt(self, encrypted_package: dict) -> str:
        """
        Descifra un paquete cifrado, verificando primero la integridad (MAC).

        Raises:
            ValueError: Si el MAC no coincide (datos alterados).
        """
        ciphertext = base64.b64decode(encrypted_package["ciphertext"])
        iv = base64.b64decode(encrypted_package["iv"])
        stored_mac = encrypted_package["mac"]

        # Verificar integridad ANTES de descifrar (Encrypt-then-MAC)
        expected_mac = hmac.new(self._key, iv + ciphertext, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(stored_mac, expected_mac):
            raise ValueError("[SEGURIDAD] MAC inválido — datos potencialmente alterados")

        keystream = self._generate_keystream(iv, len(ciphertext))
        plaintext_bytes = self._xor_blocks(ciphertext, keystream)
        return plaintext_bytes.decode('utf-8')


def demo_cifrado_datos_reposo():
    """Demuestra el cifrado de datos sensibles de TechShop en la base de datos."""
    print("\n" + "=" * 65)
    print("  TECHSHOP — CIFRADO AES-256 PARA DATOS EN REPOSO")
    print("=" * 65)

    # Simulación: TechShop usa una clave maestra (en prod: AWS KMS / HashiCorp Vault)
    # En producción: clave gestionada por AWS KMS / HashiCorp Vault — nunca hardcoded
    master_pw = os.environ.get("TECHSHOP_MASTER_KEY", "DEMO_KEY_REPLACE_IN_PROD")
    cipher = AES256Simulator(master_password=master_pw)

    # Datos sensibles a proteger
    datos_cliente = {
        "nombre": "María González",
        "email": "maria.gonzalez@email.com",
        "tarjeta": "4532-1234-5678-9010",   # PAN (Primary Account Number)
        "cvv": "392",
        "expiracion": "12/26",
        "direccion": "Calle Falsa 123, Madrid, España"
    }

    print("\n[ANTES] Datos en texto plano (vulnerable si BD es comprometida):")
    for campo, valor in datos_cliente.items():
        print(f"  {campo:12s}: {valor}")

    print("\n[PROCESO] Aplicando cifrado campo a campo...")
    datos_cifrados = {}
    for campo, valor in datos_cliente.items():
        if campo in ("tarjeta", "cvv", "expiracion"):
            paquete = cipher.encrypt(valor)
            datos_cifrados[campo] = paquete
            # Solo mostramos los primeros 30 chars del ciphertext
            preview = paquete["ciphertext"][:30] + "..."
            print(f"  {campo:12s}: [CIFRADO] {preview}")
        else:
            datos_cifrados[campo] = valor
            print(f"  {campo:12s}: {valor} (sin cifrar en este ejemplo)")

    print("\n[DESPUÉS] Lo que un atacante vería al acceder a la BD:")
    for campo, valor in datos_cifrados.items():
        if isinstance(valor, dict):
            print(f"  {campo:12s}: {{ciphertext: '{valor['ciphertext'][:20]}...', iv: '...', mac: '...'}}")
        else:
            print(f"  {campo:12s}: {valor}")

    print("\n[DESCIFRADO] Recuperando número de tarjeta autorizado:")
    tarjeta_recuperada = cipher.decrypt(datos_cifrados["tarjeta"])
    print(f"  Tarjeta descifrada: {tarjeta_recuperada}")
    print(f"  Integridad verificada: OK (HMAC-SHA256)")

    print("\n[RESUMEN AES-256]")
    print("  - Clave: 256 bits (derivada con PBKDF2, 600,000 iteraciones)")
    print("  - IV:    128 bits aleatorio por cifrado (nunca reutilizado)")
    print("  - MAC:   HMAC-SHA256 para integridad (Encrypt-then-MAC)")
    print("  - Uso:   Tarjetas, CVV, datos PII en base de datos")


if __name__ == "__main__":
    demo_cifrado_datos_reposo()
