"""
TechShop - Cifrado de Transposición (basado en Sweigart, Cap. 8-10)
====================================================================
Fuente: "Hacking Secret Ciphers with Python" - Al Sweigart

Sweigart introduce el cifrado de transposición como un paso más allá del
César: en lugar de SUSTITUIR letras, las REORDENA según una clave numérica.
El libro muestra cómo implementarlo y también cómo hackearlo.

CONTEXTO TECHSHOP:
  Al igual que el César, la transposición es vulnerable al análisis de
  frecuencias y al criptoanálisis moderno. Sweigart (Cap. 10) demuestra
  cómo descifrar mensajes de transposición sin conocer la clave.

  Sin embargo, el CONCEPTO de reordenamiento/permutación sí se usa en
  AES moderno (ShiftRows, MixColumns son operaciones de permutación).

Algoritmo (Sweigart, Cap. 8):
  1. Escribir el mensaje en filas de longitud = clave
  2. Leer por columnas para obtener el cifrado
"""

import math


def encrypt_transposition(message: str, key: int) -> str:
    """
    Cifrado de transposición columnar.
    Implementación directa basada en Sweigart (Cap. 8, p. 112).

    Ejemplo con key=8, message='Common sense is not so common':
      C o m m o n   s  (fila 1)
      e n s e   i s    (fila 2)
      n o t   s o   c  (fila 3)
      o m m o n       (fila 4)
    → Leer columnas: 'Cenoonommstmme oo snnio  s  s c'
    """
    ciphertext = [''] * key
    for col in range(key):
        pointer = col
        while pointer < len(message):
            ciphertext[col] += message[pointer]
            pointer += key
    return ''.join(ciphertext)


def decrypt_transposition(ciphertext: str, key: int) -> str:
    """
    Descifra calculando el número de filas y columnas de la rejilla.
    Sweigart (Cap. 9) explica la lógica de reconstrucción de la matriz.
    """
    num_cols = math.ceil(len(ciphertext) / key)
    num_rows = key
    num_shaded = (num_cols * num_rows) - len(ciphertext)

    plaintext = [''] * num_cols
    col = 0
    row = 0

    for symbol in ciphertext:
        plaintext[col] += symbol
        col += 1
        if (col == num_cols) or (col == num_cols - 1 and row >= num_rows - num_shaded):
            col = 0
            row += 1

    return ''.join(plaintext)


def demo_transposicion():
    print("\n" + "=" * 65)
    print("  CIFRADO DE TRANSPOSICIÓN (Sweigart, Cap. 8-10)")
    print("=" * 65)

    # Sweigart usa este mismo ejemplo en el libro
    mensaje = "Common sense is not so common."
    clave = 8

    cifrado = encrypt_transposition(mensaje, clave)
    descifrado = decrypt_transposition(cifrado, clave)

    print(f"\n[Ejemplo de Sweigart, Cap. 8]")
    print(f"  Mensaje  : '{mensaje}'")
    print(f"  Clave    : {clave} columnas")
    print(f"  Cifrado  : '{cifrado}'")
    print(f"  Descifrado: '{descifrado}'")
    print(f"  Correcto : {descifrado == mensaje}")

    print(f"\n[Visualización de la rejilla — cómo funciona]")
    print(f"  Escribir el mensaje en {clave} columnas:")
    rows = math.ceil(len(mensaje) / clave)
    for r in range(rows):
        row_chars = mensaje[r * clave:(r + 1) * clave]
        padded = row_chars.ljust(clave, '░')
        print(f"  Fila {r+1}: |{'|'.join(padded)}|")
    print(f"  Leer por columnas → texto cifrado")

    print(f"\n[Aplicación a TechShop — datos de tarjeta]")
    dato_sensible = "CVV:392 EXP:12/26"
    cifrado_ts = encrypt_transposition(dato_sensible, 5)
    print(f"  Dato     : '{dato_sensible}'")
    print(f"  Cifrado  : '{cifrado_ts}'")
    print(f"\n  PROBLEMA: Análisis de frecuencias rompe este cifrado.")
    print(f"  Sweigart (Cap. 10) demuestra cómo descifrar SIN la clave.")
    print(f"  → TechShop necesita AES-256, no transposición simple.")


if __name__ == "__main__":
    demo_transposicion()
