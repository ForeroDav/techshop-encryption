"""
TechShop - Módulo: Tokenización de tarjetas de crédito (PCI-DSS)
=================================================================
La tokenización reemplaza el número real de la tarjeta (PAN) por un token
sin valor fuera del sistema de TechShop, reduciendo el alcance del PCI-DSS.

Estándar: PCI-DSS Requirement 3.3 / 3.5
Ventaja: Incluso si la BD es robada, los tokens no tienen valor.

Proceso:
  PAN real → [Vault de tokenización] → Token
  El vault es el único lugar donde existe la relación Token↔PAN.
"""

import hashlib
import secrets
import hmac
import json
from datetime import datetime


class TokenVault:
    """
    Simula un vault de tokenización para datos de tarjetas de crédito.
    En producción: Spreedly, Basis Theory, o un HSM on-premise.
    """

    def __init__(self):
        # En producción: base de datos cifrada separada, acceso muy restringido
        self._vault: dict[str, dict] = {}
        self._vault_key = secrets.token_bytes(32)  # clave del vault

    def tokenize(self, pan: str, card_data: dict) -> str:
        """
        Reemplaza el PAN por un token único y sin valor.
        El PAN real solo se almacena (cifrado) en el vault.

        Args:
            pan: Número de tarjeta (ej: "4532123456789010")
            card_data: Datos adicionales (nombre, exp, etc.)

        Returns:
            token: String único que representa la tarjeta en el sistema
        """
        # Validar que sea un PAN (solo dígitos, 13-19 chars)
        pan_clean = pan.replace("-", "").replace(" ", "")
        if not pan_clean.isdigit() or not (13 <= len(pan_clean) <= 19):
            raise ValueError("PAN inválido")

        # Verificar si ya fue tokenizado (evitar tokens duplicados para el mismo PAN)
        pan_hash = hmac.new(self._vault_key, pan_clean.encode(), hashlib.sha256).hexdigest()
        for token, entry in self._vault.items():
            if entry.get("pan_hash") == pan_hash:
                print(f"  [TOKEN VAULT] PAN ya tokenizado — reutilizando token existente")
                return token

        # Generar token único (parece una tarjeta pero no lo es — Luhn check falla)
        # Formato: TECH-XXXX-XXXX-XXXX (no pasa validación Luhn)
        token_suffix = secrets.token_hex(6).upper()
        token = f"TECH-{token_suffix[:4]}-{token_suffix[4:8]}-{token_suffix[8:]}"

        # Almacenar en vault: solo los últimos 4 dígitos en claro (para UI)
        self._vault[token] = {
            "pan_hash": pan_hash,
            "last4": pan_clean[-4:],
            "first6": pan_clean[:6],    # BIN — identifica banco/tipo tarjeta
            "card_data": card_data,     # En prod: esto iría cifrado con AES-256
            "created_at": datetime.utcnow().isoformat() + "Z",
            "uses": 0
        }

        return token

    def detokenize(self, token: str, purpose: str = "display") -> dict:
        """
        Recupera datos de tarjeta para un token.
        En producción: requiere autenticación fuerte + log de auditoría.

        Args:
            token: El token a resolver
            purpose: "display" (retorna enmascarado) | "payment" (retorna PAN)
        """
        if token not in self._vault:
            raise ValueError(f"Token inválido o no encontrado: {token}")

        entry = self._vault[token]
        entry["uses"] += 1

        if purpose == "display":
            # Solo devolver últimos 4 dígitos (para mostrar en UI)
            return {
                "masked_pan": f"****-****-****-{entry['last4']}",
                "card_type": self._detect_card_type(entry["first6"]),
                "token": token
            }
        elif purpose == "payment":
            # Operación privilegiada — solo para procesadores de pago
            # En producción: requiere autorización especial + log de auditoría
            print(f"  [AUDITORÍA] Acceso al PAN completo — propósito: pago, token: {token}")
            return entry  # En prod: devolvería el PAN descifrado del vault cifrado

    def _detect_card_type(self, bin_prefix: str) -> str:
        """Detecta tipo de tarjeta por BIN."""
        n = bin_prefix
        if n.startswith("4"):
            return "Visa"
        elif n[:2] in [str(i) for i in range(51, 56)] or n[:4] in [str(i) for i in range(2221, 2721)]:
            return "Mastercard"
        elif n[:2] in ["34", "37"]:
            return "American Express"
        return "Desconocida"

    def get_vault_stats(self) -> dict:
        return {"total_tokens": len(self._vault), "vault_size_bytes": len(str(self._vault))}


def demo_tokenizacion():
    print("\n" + "=" * 65)
    print("  TECHSHOP — TOKENIZACIÓN PCI-DSS DE TARJETAS")
    print("=" * 65)

    vault = TokenVault()

    tarjetas = [
        {
            "pan": "4532-1234-5678-9010",
            "datos": {"titular": "María González", "exp": "12/26", "banco": "BBVA"}
        },
        {
            "pan": "5412-7512-3456-7890",
            "datos": {"titular": "Carlos Ruiz", "exp": "08/25", "banco": "Santander"}
        },
    ]

    tokens_emitidos = []

    print("\n[TOKENIZACIÓN] Procesando tarjetas de clientes...")
    for t in tarjetas:
        token = vault.tokenize(t["pan"], t["datos"])
        tokens_emitidos.append(token)
        pan_clean = t["pan"].replace("-", "")
        print(f"\n  PAN original   : {t['pan']}")
        print(f"  Token emitido  : {token}")
        print(f"  Lo que se guarda en BD de pedidos: token='{token}' (no el PAN)")

    print("\n" + "-" * 60)
    print("[USO EN INTERFAZ] Mostrando tarjeta al usuario (modo display):")
    for token in tokens_emitidos:
        info = vault.detokenize(token, purpose="display")
        print(f"  Token {token[:16]}... → {info['masked_pan']} ({info['card_type']})")

    print("\n[SEGURIDAD] Lo que un atacante obtiene si roba la BD de pedidos:")
    print("  pedido_id=1001, cliente_id=USR-40521, token='TECH-A3F2-B1C4-D5E6'")
    print("  ← El token NO es un número de tarjeta válido. Sin acceso al vault = sin datos.")

    print("\n[VENTAJA PCI-DSS] Alcance reducido:")
    print("  Sin tokenización : TODA la BD de pedidos está en alcance PCI-DSS")
    print("  Con tokenización : Solo el vault está en alcance — BD de pedidos queda fuera")

    stats = vault.get_vault_stats()
    print(f"\n  Tokens en vault: {stats['total_tokens']}")


if __name__ == "__main__":
    demo_tokenizacion()
