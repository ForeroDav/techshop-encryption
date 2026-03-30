"""
TechShop - Cifrado César (basado en Sweigart, Cap. 6-7)
=======================================================
Fuente: "Hacking Secret Ciphers with Python" - Al Sweigart

El libro introduce el Cifrado César como punto de partida para entender
los fundamentos del cifrado por sustitución. Sweigart explica cómo cada
letra del mensaje se desplaza un número fijo de posiciones en el alfabeto.

CONTEXTO TECHSHOP:
  El César por sí solo NO es seguro para datos reales — solo tiene 26 claves
  posibles, rompible en segundos por fuerza bruta. Sin embargo, entender
  sus principios es esencial para comprender por qué TechShop necesita
  algoritmos mucho más robustos como AES-256.

Principio matemático (Sweigart, Cap. 6):
  Cifrado  : C = (P + K) mod 26
  Descifrado: P = (C - K) mod 26
  Donde P = texto plano, C = cifrado, K = clave (desplazamiento)
"""

SYMBOLS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz1234567890 !?.'


def encrypt_caesar(message: str, key: int) -> str:
    """
    Cifra un mensaje usando el Cifrado César.
    Basado directamente en el código de Sweigart (Cap. 6, p. 85).

    Args:
        message: Texto plano a cifrar
        key: Desplazamiento (0 a len(SYMBOLS)-1)

    Returns:
        Texto cifrado
    """
    translated = []
    for symbol in message:
        if symbol in SYMBOLS:
            num = SYMBOLS.find(symbol)
            num = (num + key) % len(SYMBOLS)
            translated.append(SYMBOLS[num])
        else:
            translated.append(symbol)
    return ''.join(translated)


def decrypt_caesar(ciphertext: str, key: int) -> str:
    """
    Descifra aplicando el desplazamiento inverso.
    Sweigart demuestra que descifrar = cifrar con clave negativa.
    """
    return encrypt_caesar(ciphertext, -key)


def brute_force_caesar(ciphertext: str) -> list:
    """
    Ataque de fuerza bruta al César — prueba todas las claves posibles.
    Sweigart (Cap. 7) demuestra que solo hay 66 claves posibles (len SYMBOLS).
    Esto ilustra por qué el César es COMPLETAMENTE INSEGURO.

    Returns:
        Lista de (clave, texto_descifrado)
    """
    results = []
    for key in range(len(SYMBOLS)):
        decrypted = decrypt_caesar(ciphertext, key)
        results.append((key, decrypted))
    return results


def demo_cesar_vs_aes():
    """
    Compara la seguridad del César vs AES-256 aplicado a datos de TechShop.
    Demuestra por qué TechShop NO debe usar cifrados históricos.
    """
    print("\n" + "=" * 65)
    print("  CIFRADO CÉSAR (Sweigart, Cap. 6-7) — POR QUÉ NO ES SUFICIENTE")
    print("=" * 65)

    mensaje = "Tarjeta 4532 1234 5678 9010"
    clave = 13  # ROT13 — famoso caso especial del César

    cifrado = encrypt_caesar(mensaje, clave)
    descifrado = decrypt_caesar(cifrado, clave)

    print(f"\n[MENSAJE ORIGINAL] : {mensaje}")
    print(f"[CLAVE USADA]      : {clave} (desplazamiento)")
    print(f"[CIFRADO]          : {cifrado}")
    print(f"[DESCIFRADO]       : {descifrado}")

    print(f"\n[ATAQUE DE FUERZA BRUTA] — Sweigart Cap. 7:")
    print(f"  Solo existen {len(SYMBOLS)} claves posibles.")
    print(f"  Un atacante prueba todas en milisegundos:")

    resultados = brute_force_caesar(cifrado)
    print(f"\n  Clave | Resultado")
    print(f"  ------|{'-'*45}")
    for k, texto in resultados[:8]:
        marker = " ← CLAVE CORRECTA" if k == clave else ""
        print(f"   {k:3d}  | {texto}{marker}")
    print(f"  ... ({len(SYMBOLS) - 8} más)")

    print(f"\n[COMPARACIÓN DE SEGURIDAD]")
    print(f"  César AES-256:")
    print(f"  Claves posibles : {len(SYMBOLS):>20}  vs  {2**256:.2e}")
    print(f"  Tiempo de ataque: microsegundos     vs  ~{2**256 / (10**18 * 3600 * 24 * 365):.0e} años")
    print(f"  PCI-DSS aceptado: NO                vs  SÍ")
    print(f"\n  → TechShop DEBE usar AES-256, nunca cifrados históricos")


if __name__ == "__main__":
    demo_cesar_vs_aes()
