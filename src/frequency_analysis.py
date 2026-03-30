"""
TechShop - Análisis de Frecuencias (Sweigart, Cap. 19-20)
==========================================================
Fuente: "Hacking Secret Ciphers with Python" - Al Sweigart

Sweigart dedica los capítulos 19-20 a explicar el análisis de frecuencias
como la herramienta más poderosa para romper cifrados de sustitución simple.

PRINCIPIO (Sweigart, Cap. 19):
  En inglés/español, las letras no se distribuyen uniformemente:
    Español: E(12.5%) > A(12.2%) > O(8.7%) > S(7.9%) > N(7.0%)...
  Si ciframos con sustitución simple, las frecuencias se PRESERVAN.
  El atacante puede identificar qué letra cifrada corresponde a 'E'.

RELEVANCIA PARA TECHSHOP:
  Esto explica por qué AES-256 usa múltiples rondas de mezcla:
  para que patrones en el texto plano sean completamente invisibles
  en el ciphertext (propiedad de "confusión y difusión" de Shannon).
"""


# Frecuencias de letras en español (Sweigart adapta para inglés, aquí usamos español)
FREQ_ESPANOL = {
    'E': 12.53, 'A': 12.15, 'O': 8.68, 'S': 7.98, 'N': 7.01,
    'R': 6.87, 'I': 6.25, 'L': 4.97, 'U': 3.93, 'D': 3.86,
    'T': 4.63, 'C': 4.68, 'M': 3.15, 'P': 2.51, 'B': 1.42,
    'G': 1.01, 'V': 0.90, 'Y': 0.90, 'Q': 0.88, 'H': 0.70,
    'F': 0.69, 'Z': 0.52, 'J': 0.44, 'X': 0.22, 'W': 0.02, 'K': 0.01
}

# Orden de letras más comunes en español
FREQ_ORDER_ES = 'EAOSRNILUD TCMBPGVYQHFZJXWK'


def get_letter_count(message: str) -> dict:
    """
    Cuenta la frecuencia de cada letra en un mensaje.
    Implementación basada en Sweigart (Cap. 19, p. 268).
    """
    letter_count = {letter: 0 for letter in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'}
    for letter in message.upper():
        if letter in letter_count:
            letter_count[letter] += 1
    return letter_count


def get_freq_order(message: str) -> str:
    """
    Devuelve las letras del mensaje ordenadas por frecuencia (mayor a menor).
    Sweigart usa esto para mapear letras cifradas a letras del idioma.
    """
    letter_count = get_letter_count(message)
    freq_pairs = [(count, letter) for letter, count in letter_count.items()]
    freq_pairs.sort(key=lambda x: (-x[0], x[1]))
    return ''.join(pair[1] for pair in freq_pairs)


def analyze_cipher_vulnerability(ciphertext: str, cipher_name: str):
    """
    Analiza si un texto cifrado es vulnerable al análisis de frecuencias.
    Calcula qué tan cerca está la distribución del texto cifrado al español.
    """
    freq_order = get_freq_order(ciphertext)
    letter_count = get_letter_count(ciphertext)
    total = sum(letter_count.values())

    if total == 0:
        return

    print(f"\n[ANÁLISIS DE FRECUENCIAS — {cipher_name}]")
    print(f"  Las 8 letras más frecuentes en el texto cifrado:")
    print(f"  {freq_order[:8]}")
    print(f"  Las 8 más frecuentes en ESPAÑOL:")
    print(f"  {FREQ_ORDER_ES[:8]}")

    # Calcular chi-cuadrado simplificado
    chi2 = 0
    for letter in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ':
        observed = letter_count[letter] / total * 100
        expected = FREQ_ESPANOL.get(letter, 0.5)
        chi2 += (observed - expected) ** 2 / (expected + 0.01)

    # Menor chi2 = más parecido al idioma natural = MÁS VULNERABLE
    vulnerability = "ALTA" if chi2 < 100 else "MEDIA" if chi2 < 500 else "BAJA"
    print(f"  Chi² = {chi2:.1f} — Vulnerabilidad al análisis: {vulnerability}")

    if vulnerability in ("ALTA", "MEDIA"):
        print(f"  ⚠ Este cifrado NO es seguro para TechShop")
    else:
        print(f"  ✓ Distribución uniforme — resistente al análisis de frecuencias")


def demo_frecuencias():
    print("\n" + "=" * 65)
    print("  ANÁLISIS DE FRECUENCIAS (Sweigart, Cap. 19-20)")
    print("=" * 65)

    import os

    # Texto de ejemplo suficientemente largo para análisis
    texto_plano = (
        "El cliente compro una computadora portatil en nuestra tienda en linea. "
        "Los datos de su tarjeta de credito fueron procesados de manera segura. "
        "El numero de tarjeta es sensible y debe estar protegido en todo momento. "
        "La encriptacion es fundamental para proteger la informacion personal. "
    ) * 2

    # 1. Cifrado César (vulnerable)
    from src.caesar_cipher import encrypt_caesar
    cifrado_cesar = encrypt_caesar(texto_plano, 13)

    # 2. Vigenère con clave corta (vulnerable)
    from src.vigenere_cipher import encrypt_vigenere
    cifrado_vig = encrypt_vigenere(texto_plano, "CLAVE")

    # 3. "AES" simulado — XOR con keystream pseudoaleatorio (resistente)
    import hashlib, hmac as hmac_mod
    key = os.urandom(32)
    iv = os.urandom(16)
    msg_bytes = texto_plano.encode()
    ks = hmac_mod.new(key, iv, hashlib.sha256).digest() * (len(msg_bytes) // 32 + 1)
    aes_sim = bytes(a ^ b for a, b in zip(msg_bytes, ks[:len(msg_bytes)]))
    cifrado_aes = aes_sim.hex().upper()

    print(f"\nTexto plano ({len(texto_plano)} caracteres):")
    print(f"  '{texto_plano[:80]}...'")

    analyze_cipher_vulnerability(cifrado_cesar, "César (clave=13)")
    analyze_cipher_vulnerability(cifrado_vig, "Vigenère (clave='CLAVE')")
    analyze_cipher_vulnerability(cifrado_aes, "AES-256-simulado")

    print(f"\n[CONCLUSIÓN PARA TECHSHOP — Sweigart Cap. 19]")
    print(f"  Los cifrados históricos PRESERVAN las frecuencias del idioma.")
    print(f"  AES-256 en modo GCM produce salida estadísticamente aleatoria:")
    print(f"  distribución uniforme → inmune al análisis de frecuencias.")
    print(f"  Shannon llamó a estas propiedades 'confusión' y 'difusión'.")


if __name__ == "__main__":
    demo_frecuencias()
