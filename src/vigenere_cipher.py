"""
TechShop - Cifrado de Vigenère + One-Time Pad (Sweigart, Cap. 22-23)
======================================================================
Fuente: "Hacking Secret Ciphers with Python" - Al Sweigart

Sweigart presenta el Vigenère como "el cifrado indescifrable" de la historia
(así lo llamaban en el siglo XIX) y luego explica en Cap. 20 cómo Kasiski
lo rompió. El One-Time Pad (OTP) es la única variante teóricamente perfecta.

CONTEXTO TECHSHOP:
  El Vigenère usa una CLAVE REPETITIVA → vulnerable al análisis Kasiski.
  El OTP usa una clave verdaderamente aleatoria de la misma longitud que
  el mensaje → teóricamente irrompible, pero IMPRÁCTICO para TechShop
  porque requeriría compartir claves del tamaño de cada transacción.

  El AES moderno combina lo mejor: clave fija pequeña (256 bits) con
  expansión de clave y múltiples rondas, logrando seguridad práctica.

Algoritmo Vigenère (Sweigart, Cap. 22):
  C[i] = (P[i] + K[i % len(K)]) mod 26
"""

LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'


def encrypt_vigenere(message: str, key: str) -> str:
    """
    Cifra usando Vigenère polyalphabetic cipher.
    Basado en Sweigart (Cap. 22, p. 305).

    La clave se repite cíclicamente sobre el mensaje.
    A diferencia del César (clave = 1 número), Vigenère usa múltiples
    desplazamientos según los caracteres de la clave.
    """
    key_index = 0
    key_upper = key.upper()
    translated = []

    for symbol in message.upper():
        if symbol in LETTERS:
            num = LETTERS.find(symbol)
            num = (num + LETTERS.find(key_upper[key_index])) % len(LETTERS)
            translated.append(LETTERS[num])
            key_index = (key_index + 1) % len(key_upper)
        else:
            translated.append(symbol)

    return ''.join(translated)


def decrypt_vigenere(ciphertext: str, key: str) -> str:
    """
    Descifra Vigenère invirtiendo el desplazamiento.
    Sweigart: mismo algoritmo, clave con signo negativo.
    """
    key_index = 0
    key_upper = key.upper()
    translated = []

    for symbol in ciphertext.upper():
        if symbol in LETTERS:
            num = LETTERS.find(symbol)
            num = (num - LETTERS.find(key_upper[key_index])) % len(LETTERS)
            translated.append(LETTERS[num])
            key_index = (key_index + 1) % len(key_upper)
        else:
            translated.append(symbol)

    return ''.join(translated)


def one_time_pad_encrypt(message: str, key_bytes: bytes) -> bytes:
    """
    One-Time Pad — XOR del mensaje con clave verdaderamente aleatoria.
    Sweigart (Cap. 23): El OTP es perfectamente seguro si y solo si:
      1. La clave es verdaderamente aleatoria (os.urandom)
      2. La clave tiene la MISMA longitud que el mensaje
      3. La clave NUNCA se reutiliza

    Esta es la base matemática del cifrado de flujo moderno.
    """
    import os
    if key_bytes is None:
        import os
        key_bytes = os.urandom(len(message))

    msg_bytes = message.encode('utf-8')
    if len(key_bytes) < len(msg_bytes):
        raise ValueError("OTP: la clave debe ser tan larga como el mensaje")

    ciphertext = bytes(m ^ k for m, k in zip(msg_bytes, key_bytes))
    return ciphertext, key_bytes


def one_time_pad_decrypt(ciphertext: bytes, key_bytes: bytes) -> str:
    """XOR es su propia inversa — mismo proceso para descifrar."""
    plaintext_bytes = bytes(c ^ k for c, k in zip(ciphertext, key_bytes))
    return plaintext_bytes.decode('utf-8')


def demo_vigenere_y_otp():
    print("\n" + "=" * 65)
    print("  VIGENÈRE + ONE-TIME PAD (Sweigart, Cap. 22-23)")
    print("=" * 65)

    # --- Vigenère ---
    mensaje = "TARJETA VISA VENCE DICIEMBRE"
    clave_vig = "TECHSHOP"

    cifrado_v = encrypt_vigenere(mensaje, clave_vig)
    descifrado_v = decrypt_vigenere(cifrado_v, clave_vig)

    print(f"\n[VIGENÈRE — Polialfabético]")
    print(f"  Mensaje  : {mensaje}")
    print(f"  Clave    : {clave_vig} (se repite: TECHSHOPTECHSHOP...)")
    print(f"  Cifrado  : {cifrado_v}")
    print(f"  Descifrado: {descifrado_v}")

    print(f"\n  Vulnerabilidad (Sweigart, Cap. 20 — Kasiski):")
    print(f"  Si la clave se repite, patrones en el texto → revelan longitud de clave")
    print(f"  Luego análisis de frecuencias rompe cada Caesar sub-cifrado")
    print(f"  Sweigart demuestra: Vigenère con clave corta = rompible")

    # --- One-Time Pad ---
    import os
    mensaje_otp = "CVV:392"
    ciphertext_otp, otp_key = one_time_pad_encrypt(mensaje_otp, None)
    recuperado = one_time_pad_decrypt(ciphertext_otp, otp_key)

    print(f"\n[ONE-TIME PAD — Teóricamente perfecto]")
    print(f"  Mensaje  : '{mensaje_otp}'")
    print(f"  Clave OTP: {otp_key.hex()} (aleatoria, longitud = mensaje)")
    print(f"  Cifrado  : {ciphertext_otp.hex()}")
    print(f"  Descifrado: '{recuperado}'")

    print(f"\n  Por qué el OTP es IMPRÁCTICO para TechShop:")
    print(f"  • Clave tan larga como cada transacción → distribución imposible")
    print(f"  • Si se reutiliza la clave → perfectamente rompible (two-time pad)")
    print(f"  • TechShop hace millones de transacciones → millones de claves OTP")

    print(f"\n[EVOLUCIÓN HACIA AES]")
    print(f"  César      → 26 claves, rompible en microsegundos")
    print(f"  Vigenère   → 26^n claves, rompible con Kasiski + frecuencias")
    print(f"  OTP        → Irrompible, pero impráctico")
    print(f"  AES-256    → 2^256 claves, práctico, aprobado NIST/PCI-DSS ✓")


if __name__ == "__main__":
    demo_vigenere_y_otp()
