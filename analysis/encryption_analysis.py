"""
TechShop - Análisis Completo: Respuesta al Foro
================================================
Fuente principal : "Hacking Secret Ciphers with Python" - Al Sweigart
Fuente secundaria: NIST SP 800-57, PCI-DSS v4.0, RFC 8446, OWASP

Este módulo integra los conceptos del libro de Sweigart con los
estándares modernos requeridos por TechShop para responder las
dos preguntas del caso de estudio.
"""

import hashlib
import hmac
import os
import secrets
import base64


# ─────────────────────────────────────────────────────────────────────────────
# PREGUNTA 1
# ─────────────────────────────────────────────────────────────────────────────

def pregunta_1():
    print("""
╔══════════════════════════════════════════════════════════════════════╗
║  PREGUNTA 1: ¿Por qué es fundamental implementar encriptación?      ║
╚══════════════════════════════════════════════════════════════════════╝

─── FUNDAMENTO CONCEPTUAL (Sweigart, Introducción + Cap. 1) ──────────

Sweigart abre el libro explicando que la criptografía nace de la necesidad
de comunicar información sensible a través de canales inseguros. El mismo
problema que Julius César enfrentó (mensajes interceptados por el enemigo)
es exactamente lo que TechShop enfrenta hoy en Internet.

El libro establece dos propiedades esenciales de cualquier sistema seguro:
  • CONFIDENCIALIDAD: solo quien tiene la clave puede leer el mensaje.
  • INTEGRIDAD     : cualquier alteración del mensaje debe ser detectable.

─── RIESGO 1: INTERCEPTACIÓN DE DATOS EN TRÁNSITO ───────────────────

Sweigart (Cap. 1) describe cómo los cifrados históricos fallaban
porque un atacante podía capturar el mensaje en tránsito y analizarlo.
En el contexto moderno de TechShop, esto se llama:

  Ataque Man-in-the-Middle (MitM):
  ┌────────────┐   HTTP plano   ┌──────────┐   HTTP plano   ┌────────────┐
  │  CLIENTE   │ ─────────────► │ ATACANTE │ ─────────────► │  SERVIDOR  │
  │ TechShop   │                │ (Wiresh.) │                │ TechShop   │
  └────────────┘                └──────────┘                └────────────┘
         ↑                           ↓
         └── Ve todo el tráfico ─────┘
             incluyendo: {"tarjeta":"4532...","cvv":"392"}

  SIN cifrado: el atacante en la red (WiFi pública, ISP comprometido,
  router infectado) captura los datos de pago en texto plano.
  CON TLS 1.3 : el atacante solo ve bytes cifrados ilegibles con AES-256-GCM.

─── RIESGO 2: ACCESO NO AUTORIZADO A DATOS EN REPOSO ────────────────

Sweigart demuestra en Cap. 7 (fuerza bruta) y Cap. 20 (Kasiski) que
cifrados débiles son rompibles. Analogía moderna: si TechShop almacena
datos en una BD sin cifrar y sufre una inyección SQL o una brecha de
credenciales, todos los datos quedan expuestos inmediatamente.

  BD sin cifrar (vulnerable):
    tabla_clientes: {nombre:'María González', tarjeta:'4532123456789010', cvv:'392'}
    → El atacante con acceso a la BD tiene TODOS los datos en texto plano.

  BD con AES-256 (protegida):
    tabla_clientes: {nombre:'María González', tarjeta_enc:'aGVsbG8gd29ybGQ...', mac:'3f9a...'}
    → El atacante ve solo ciphertext. Sin la clave del KMS: inutilizable.

─── RIESGO 3: MARCO REGULATORIO ─────────────────────────────────────

A diferencia de los cifrados del libro (históricos, sin regulación),
TechShop opera bajo leyes que exigen cifrado obligatorio:

  • PCI-DSS v4.0 — Req. 3.4 : cifrar PAN almacenado con algoritmo fuerte
  • PCI-DSS v4.0 — Req. 4.2.1: TLS 1.2+ para datos en tránsito
  • GDPR Art. 32            : cifrado como medida técnica apropiada
  • Multas PCI-DSS           : hasta $100,000/mes + revocación del merchant

  La encriptación NO es opcional para TechShop — es un requisito legal.

─── CONCLUSIÓN PREGUNTA 1 ───────────────────────────────────────────

Sweigart resume el objetivo de la criptografía en la primera página:
"hacer que el mensaje sea ilegible para todos excepto el destinatario".
Para TechShop, esto se traduce en tres garantías:

  1. CONFIDENCIALIDAD : datos de pago cifrados = ilegibles sin la clave
  2. INTEGRIDAD       : HMAC/AEAD detecta alteraciones del ciphertext
  3. AUTENTICIDAD     : TLS verifica que es realmente techshop.com
""")


# ─────────────────────────────────────────────────────────────────────────────
# PREGUNTA 2
# ─────────────────────────────────────────────────────────────────────────────

def pregunta_2():
    print("""
╔══════════════════════════════════════════════════════════════════════╗
║  PREGUNTA 2: ¿Qué métodos de cifrado recomienda para TechShop?     ║
╚══════════════════════════════════════════════════════════════════════╝

─── EVOLUCIÓN DESDE EL LIBRO ────────────────────────────────────────

Sweigart presenta una progresión de cifrados, cada uno más robusto:

  César (Cap. 6)     → 26 claves  → roto en < 1 segundo
  Transposición (8)  → n! claves  → vulnerable a análisis estadístico
  Vigenère (Cap. 22) → 26^n       → roto con Kasiski (Sweigart, Cap. 20)
  OTP (Cap. 23)      → perfecto, pero impráctico (clave = longitud mensaje)
  ────────────────────────────────────────────────────────────────────
  AES-256 (moderno)  → 2^256      → estándar NIST, aprobado PCI-DSS ✓
  TLS 1.3 (moderno)  → protocolo  → RFC 8446, protege el tránsito ✓

El salto del OTP al AES moderno resuelve el problema central del libro:
¿cómo tener seguridad perfecta O CASI PERFECTA con una clave pequeña?
AES logra esto mediante 10-14 rondas de sustitución + permutación.

══════════════════════════════════════════════════════════════════════
MÉTODO 1: AES-256-GCM — Datos en REPOSO
══════════════════════════════════════════════════════════════════════

Conexión con Sweigart: El libro muestra en Cap. 6 que la sustitución
(César) y en Cap. 8 que la permutación (transposición) son los dos
pilares del cifrado. AES combina AMBOS en 14 rondas (modo 256-bit):
  • SubBytes   → sustitución no lineal (S-Box de 256 entradas)
  • ShiftRows  → permutación de filas
  • MixColumns → mezcla de columnas (difusión)
  • AddRoundKey → XOR con clave de ronda (como el OTP de Sweigart)

Especificaciones técnicas:
  Algoritmo  : AES-256 (Advanced Encryption Standard, FIPS 197)
  Modo       : GCM — Galois/Counter Mode (AEAD: cifrado + autenticación)
  Clave      : 256 bits (2^256 combinaciones)
  IV/Nonce   : 96 bits, único y aleatorio por cada operación
  Tag        : 128 bits (GHASH — detecta cualquier alteración)
  Estándares : FIPS 197, NIST SP 800-38D, PCI-DSS Req. 3.4

Sweigart (Cap. 23, OTP) explica el XOR como operación base:
  plaintext XOR keystream = ciphertext  ← esto es AES en modo CTR/GCM
  ciphertext XOR keystream = plaintext  ← misma operación, reversible

  La diferencia con el OTP: AES genera el keystream de forma
  pseudoaleatoria desde una clave pequeña (256 bits) y un IV.
  Computacionalmente indistinguible de aleatoriedad verdadera.

¿Qué protege en TechShop?
  ✓ Número de tarjeta de crédito (PAN) en la base de datos
  ✓ Código CVV durante almacenamiento temporal
  ✓ Información personal (nombre, dirección, email)
  ✓ Historial de transacciones sensibles

Implementación práctica:
  • La clave AES-256 NUNCA se guarda en el código (como Sweigart advierte
    sobre las claves en Cap. 14) — se gestiona en AWS KMS / HashiCorp Vault
  • Cada campo sensible usa un IV diferente (sin reutilización)
  • El tag GCM verifica integridad antes de descifrar (Encrypt-then-MAC)

══════════════════════════════════════════════════════════════════════
MÉTODO 2: TLS 1.3 — Datos en TRÁNSITO
══════════════════════════════════════════════════════════════════════

Conexión con Sweigart: El libro (Cap. 23) introduce la idea de que
emisor y receptor deben compartir una clave secreta de antemano.
TLS 1.3 resuelve esto con criptografía asimétrica en el handshake:
usa ECDH (Elliptic-Curve Diffie-Hellman) para que ambas partes
deriven la misma clave de sesión SIN transmitirla por la red.

Especificaciones técnicas:
  Protocolo    : TLS 1.3 (RFC 8446, agosto 2018)
  Handshake    : ECDHE — clave efímera, nunca viaja por la red
  Cifrado data : AES-256-GCM (misma base que Método 1)
  Alternativa  : ChaCha20-Poly1305 (para dispositivos sin AES-NI)
  Autenticación: Certificado X.509, firmado por CA confiable
  PFS          : Perfect Forward Secrecy — clave nueva por sesión
  Estándares   : RFC 8446, PCI-DSS Req. 4.2.1

Por qué TLS 1.3 supera a versiones anteriores:
  • TLS 1.0/1.1: vulnerables a BEAST, POODLE — descontinuados
  • TLS 1.2    : aún aceptable, pero handshake más lento (2-RTT)
  • TLS 1.3    : 1-RTT handshake, elimina suites inseguras, PFS obligatorio
  • SSL 3.0    : NUNCA usar (vulnerable a POODLE, DROWN)

¿Qué protege en TechShop?
  ✓ Datos de pago enviados desde el navegador del cliente
  ✓ Credenciales de login (usuario/contraseña)
  ✓ Comunicación entre microservicios internos (mTLS)
  ✓ Llamadas API a pasarelas de pago (Stripe, Redsys, PayPal)

Configuración de producción para Nginx:
  ssl_protocols              TLSv1.2 TLSv1.3;
  ssl_ciphers                TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES256-GCM-SHA384;
  ssl_prefer_server_ciphers  off;  # En TLS 1.3 el cliente elige
  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

══════════════════════════════════════════════════════════════════════
TABLA COMPARATIVA FINAL
══════════════════════════════════════════════════════════════════════

Criterio           César/Vigenère         AES-256-GCM         TLS 1.3
──────────────── ──────────────────── ──────────────── ─────────────────
Sweigart capítulo Cap. 6-7 / 22-23    (base del OTP)   (base asimétrica)
Espacio de claves 26 / 26^n           2^256            ECDH efímero
Rompible?         Sí (Sweigart lo     No (computac.)   No (matemáticas
                  demuestra)                            de curva elípt.)
AEAD (integridad) No                  Sí (GCM tag)     Sí (MAC interno)
PCI-DSS aprobado  No                  Sí               Sí
Uso en TechShop   Solo educativo      Datos en reposo  Datos en tránsito
""")


# ─────────────────────────────────────────────────────────────────────────────
# DEMO EN CÓDIGO
# ─────────────────────────────────────────────────────────────────────────────

def demo_codigo():
    print("""
╔══════════════════════════════════════════════════════════════════════╗
║  DEMOSTRACIÓN EN CÓDIGO — Primitivas reales de Python stdlib        ║
╚══════════════════════════════════════════════════════════════════════╝
""")

    # ── AES-256 simulado con primitivas reales ──
    print("─── MÉTODO 1: AES-256-GCM (simulado con PBKDF2 + HMAC) ─────────\n")

    # Derivar clave con PBKDF2 (igual que hace AES al derivar claves de ronda)
    password = b"TechShop_MasterKey"
    salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac('sha256', password, salt, 600_000, dklen=32)
    iv = os.urandom(12)   # 96 bits para GCM

    # Datos sensibles de TechShop a cifrar
    pan = "4532123456789010"
    pan_bytes = pan.encode()

    # Generar keystream (analogía al AES-CTR que usa GCM internamente)
    ks = hmac.new(key, iv + b'\x00' * 4, hashlib.sha256).digest()[:len(pan_bytes)]
    ciphertext = bytes(p ^ k for p, k in zip(pan_bytes, ks))

    # GHASH simulado con HMAC (integridad — la "G" de GCM)
    tag = hmac.new(key, iv + ciphertext, hashlib.sha256).digest()[:16]

    print(f"  Dato original  : '{pan}' (PAN de tarjeta)")
    print(f"  Clave (256 bit): {key.hex()[:32]}...")
    print(f"  IV (96 bits)   : {iv.hex()}")
    print(f"  Ciphertext     : {ciphertext.hex()}")
    print(f"  Auth Tag (GCM) : {tag.hex()} (128 bits)")

    # Verificar y descifrar
    tag_check = hmac.new(key, iv + ciphertext, hashlib.sha256).digest()[:16]
    if hmac.compare_digest(tag, tag_check):
        recovered = bytes(c ^ k for c, k in zip(ciphertext, ks)).decode()
        print(f"\n  Integridad verificada: OK")
        print(f"  PAN descifrado       : '{recovered}'")
    else:
        print(f"\n  ERROR: tag inválido — datos comprometidos")

    # ── TLS 1.3 metadatos ──
    print("\n─── MÉTODO 2: TLS 1.3 (configuración real Python ssl) ──────────\n")

    import ssl
    ctx = ssl.create_default_context()
    print(f"  TLS mínimo del sistema : {ctx.minimum_version.name}")
    print(f"  TLS máximo del sistema : {ctx.maximum_version.name}")
    print(f"  Cipher suites TLS 1.3 preferidas para TechShop:")
    print(f"    1. TLS_AES_256_GCM_SHA384      (256 bit, AEAD)")
    print(f"    2. TLS_CHACHA20_POLY1305_SHA256 (256 bit, AEAD, móvil)")
    print(f"    3. TLS_AES_128_GCM_SHA256       (128 bit, AEAD, mínimo)")

    # ECDH conceptual
    priv_a = int.from_bytes(os.urandom(32), 'big')
    priv_b = int.from_bytes(os.urandom(32), 'big')
    # Simulación numérica de DH (simplificado)
    P = 2**255 - 19  # primo de Curve25519
    g = 9
    pub_a = pow(g, priv_a, P)
    pub_b = pow(g, priv_b, P)
    shared_a = pow(pub_b, priv_a, P)
    shared_b = pow(pub_a, priv_b, P)

    print(f"\n  Simulación ECDH (base de TLS 1.3 key exchange):")
    print(f"  Cliente genera clave efímera: priv_a = {priv_a % 10**6}... (privada)")
    print(f"  Servidor genera clave efímera: priv_b = {priv_b % 10**6}... (privada)")
    print(f"  Ambos derivan el mismo secreto:")
    print(f"    shared_a == shared_b: {shared_a == shared_b} ← mismo secreto sin transmitirlo")
    print(f"  Perfect Forward Secrecy: cada sesión usa claves diferentes ✓")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("\n" + "█" * 70)
    print("  TECHSHOP — ANÁLISIS DE ENCRIPTACIÓN")
    print("  Fuente: 'Hacking Secret Ciphers with Python' - Al Sweigart")
    print("  + NIST SP 800-57, PCI-DSS v4.0, RFC 8446")
    print("█" * 70)

    pregunta_1()
    pregunta_2()
    demo_codigo()

    print("""
╔══════════════════════════════════════════════════════════════════════╗
║  CONCLUSIÓN FINAL                                                   ║
╚══════════════════════════════════════════════════════════════════════╝

Sweigart construye su libro mostrando la EVOLUCIÓN del cifrado:
cada capítulo rompe el anterior, motivando el siguiente más robusto.
TechShop debe estar al final de esa evolución, no en el principio.

ARQUITECTURA RECOMENDADA PARA TECHSHOP:

  CAPA 1 — EN TRÁNSITO:
  ┌────────────────────────────────────────────────────────────────┐
  │  TLS 1.3 (RFC 8446)                                          │
  │  • ECDHE para key exchange (PFS garantizado)                 │
  │  • AES-256-GCM para cifrado del payload                      │
  │  • Certificado X.509 RSA-4096 o ECDSA-P256                   │
  │  • HSTS: max-age=31536000 (forzar HTTPS en navegadores)      │
  └────────────────────────────────────────────────────────────────┘

  CAPA 2 — EN REPOSO:
  ┌────────────────────────────────────────────────────────────────┐
  │  AES-256-GCM (FIPS 197 + NIST SP 800-38D)                    │
  │  • Cifrado a nivel de columna: solo PAN, CVV, PII sensible   │
  │  • IV de 96 bits único por operación (os.urandom)            │
  │  • Claves gestionadas en KMS (AWS KMS / HashiCorp Vault)     │
  │  • Tokenización PCI-DSS para reducir alcance del PAN         │
  └────────────────────────────────────────────────────────────────┘

  CAPA 3 — CONTRASEÑAS:
  ┌────────────────────────────────────────────────────────────────┐
  │  PBKDF2-HMAC-SHA256 (NIST SP 800-132)                        │
  │  • 600,000 iteraciones (OWASP 2023)                          │
  │  • Salt único de 256 bits por usuario                        │
  │  • Alternativa: Argon2id (ganador PHC 2015)                  │
  └────────────────────────────────────────────────────────────────┘

Con esta arquitectura TechShop:
  ✓ Cumple PCI-DSS v4.0 y GDPR Art. 32
  ✓ Resiste los ataques que Sweigart demuestra en su libro
  ✓ Protege datos en tránsito (MitM) Y en reposo (brecha de BD)
  ✓ Mantiene la experiencia del usuario (TLS es transparente)
""")


if __name__ == "__main__":
    main()
