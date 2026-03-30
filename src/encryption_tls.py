"""
TechShop - Módulo: TLS 1.3 para datos en TRÁNSITO
===================================================
Demuestra cómo TechShop protege los datos durante la transmisión
entre el navegador del cliente y el servidor de la tienda.

Método: TLS 1.3 (Transport Layer Security)
Estándar: RFC 8446, PCI-DSS Requirement 4.2.1
Uso: Toda comunicación HTTP → HTTPS, APIs de pago, webhooks

Este módulo:
1. Muestra la configuración correcta de TLS en Python
2. Simula el handshake y los metadatos de una conexión segura
3. Demuestra la diferencia entre HTTP (inseguro) y HTTPS (seguro)
"""

import ssl
import hashlib
import hmac
import os
import base64
import json
from datetime import datetime


class TLSConnectionSimulator:
    """
    Simula los metadatos y proceso de una conexión TLS 1.3.
    Muestra qué información es visible para un atacante en cada escenario.
    """

    # Cipher suites recomendados para TLS 1.3 (todos con Perfect Forward Secrecy)
    TLS13_CIPHER_SUITES = [
        "TLS_AES_256_GCM_SHA384",        # Preferido — AES-256 + AEAD
        "TLS_AES_128_GCM_SHA256",        # Aceptable
        "TLS_CHACHA20_POLY1305_SHA256",  # Alternativa para dispositivos móviles
    ]

    def __init__(self, domain: str = "techshop.com"):
        self.domain = domain
        self.session_id = base64.b64encode(os.urandom(16)).decode()
        self.server_random = os.urandom(32).hex()
        self.client_random = os.urandom(32).hex()

    def simulate_handshake(self) -> dict:
        """
        Simula el handshake TLS 1.3 (1-RTT).
        En TLS 1.3 el handshake es más rápido y seguro que TLS 1.2.
        """
        print("\n[TLS 1.3 HANDSHAKE SIMULADO]")
        print(f"  Cliente → Servidor: ClientHello (soporta TLS 1.3)")
        print(f"    client_random : {self.client_random[:32]}...")
        print(f"    cipher_suites : {self.TLS13_CIPHER_SUITES}")
        print(f"    key_share     : (clave pública ECDH efímera)")
        print()
        print(f"  Servidor → Cliente: ServerHello + Certificate + Finished")
        print(f"    server_random : {self.server_random[:32]}...")
        print(f"    cipher_suite  : {self.TLS13_CIPHER_SUITES[0]} (seleccionado)")
        print(f"    certificate   : CN={self.domain}, issuer=DigiCert TLS RSA SHA256")
        print(f"    session_id    : {self.session_id}")
        print()
        print(f"  Cliente → Servidor: Finished (handshake completo en 1-RTT)")
        print(f"  [OK] Canal cifrado establecido — toda comunicación posterior cifrada")

        return {
            "protocol": "TLSv1.3",
            "cipher_suite": self.TLS13_CIPHER_SUITES[0],
            "domain": self.domain,
            "forward_secrecy": True,
            "session_id": self.session_id
        }

    def show_http_vs_https(self, payload: dict):
        """
        Muestra lo que un atacante vería en un ataque Man-in-the-Middle
        en HTTP plano vs HTTPS con TLS 1.3.
        """
        payload_json = json.dumps(payload, ensure_ascii=False)

        print("\n" + "-" * 60)
        print("  COMPARACIÓN: HTTP (inseguro) vs HTTPS/TLS 1.3 (seguro)")
        print("-" * 60)

        print("\n[HTTP — SIN CIFRAR] Lo que un atacante en la red capturaría:")
        print(f"  POST /api/checkout HTTP/1.1")
        print(f"  Host: techshop.com")
        print(f"  Content-Type: application/json")
        print(f"")
        print(f"  {payload_json}")
        print("  ^^^ DATOS COMPLETAMENTE VISIBLES — riesgo crítico")

        print("\n[HTTPS/TLS 1.3 — CIFRADO] Lo que el mismo atacante vería:")
        # Simular el aspecto de datos TLS cifrados
        fake_record = os.urandom(len(payload_json.encode()) + 21)
        print(f"  [TLS Application Data Record]")
        print(f"  Content-Type : 23 (Application Data)")
        print(f"  Version      : TLS 1.2 (record layer — real payload es TLS 1.3)")
        print(f"  Length       : {len(fake_record)} bytes")
        print(f"  Encrypted    : {fake_record[:40].hex()}...")
        print("  ^^^ DATOS ILEGIBLES — atacante solo ve tamaño aproximado y dominio")


def demo_configuracion_ssl_python():
    """
    Muestra cómo configurar correctamente TLS en un servidor Python.
    Código real que TechShop usaría en producción.
    """
    print("\n[CONFIGURACIÓN TLS PARA SERVIDOR TECHSHOP — CÓDIGO REAL]")
    print("-" * 60)

    codigo = """
import ssl

def crear_contexto_tls_seguro() -> ssl.SSLContext:
    \"\"\"
    Configuración TLS 1.3 endurecida para TechShop.
    Cumple: PCI-DSS 4.2.1, OWASP Transport Layer Security Cheat Sheet.
    \"\"\"
    # Usar el contexto con propósito de servidor
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    # Forzar mínimo TLS 1.2, preferir TLS 1.3
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3

    # Cargar certificado y clave privada (emitido por CA confiable)
    ctx.load_cert_chain(
        certfile="/etc/ssl/techshop/techshop.com.crt",
        keyfile="/etc/ssl/techshop/techshop.com.key"
    )

    # Deshabilitar cipher suites débiles (RC4, DES, 3DES, MD5)
    ctx.set_ciphers(
        "TLS_AES_256_GCM_SHA384:"
        "TLS_AES_128_GCM_SHA256:"
        "TLS_CHACHA20_POLY1305_SHA256:"
        "ECDHE-RSA-AES256-GCM-SHA384"
    )

    # HSTS: instruye al navegador a usar siempre HTTPS
    # (configurar en el servidor web: Strict-Transport-Security: max-age=31536000)

    return ctx

# Iniciar servidor HTTPS
import http.server
ctx = crear_contexto_tls_seguro()
server = http.server.HTTPServer(('0.0.0.0', 443), MiHandler)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"""
    print(codigo)


def demo_tls_datos_transito():
    """Demo principal del módulo TLS."""
    print("\n" + "=" * 65)
    print("  TECHSHOP — TLS 1.3 PARA DATOS EN TRÁNSITO")
    print("=" * 65)

    sim = TLSConnectionSimulator("techshop.com")
    conn = sim.simulate_handshake()

    datos_pago = {
        "cliente_id": "USR-40521",
        "numero_tarjeta": "4532123456789010",
        "cvv": "392",
        "expiracion": "12/26",
        "monto": 299.99,
        "moneda": "EUR"
    }

    sim.show_http_vs_https(datos_pago)
    demo_configuracion_ssl_python()

    print("\n[RESUMEN TLS 1.3]")
    print("  - Protocolo  : TLS 1.3 (RFC 8446, 2018)")
    print("  - Cifrado    : AES-256-GCM (AEAD — autenticación + cifrado)")
    print("  - Handshake  : 1-RTT (más rápido que TLS 1.2)")
    print("  - PFS        : Sí — ECDHE (clave efímera por sesión)")
    print("  - Uso        : Todo el tráfico HTTPS de TechShop")
    print("  - Certificado: X.509 RSA-2048/ECDSA-P256, CA confiable")
    print(f"\n  Conexión simulada exitosa:")
    for k, v in conn.items():
        print(f"    {k:20s}: {v}")


if __name__ == "__main__":
    demo_tls_datos_transito()
