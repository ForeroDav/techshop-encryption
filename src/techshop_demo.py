"""
TechShop - Demo Integrado del Sistema de Encriptación
======================================================
Fuente: "Hacking Secret Ciphers with Python" - Al Sweigart
        + Estándares modernos: AES-256, TLS 1.3, PCI-DSS

Ejecuta todos los módulos del proyecto en secuencia:
  1. Cifrados históricos del libro (César, Transposición, Vigenère, OTP)
  2. Análisis de frecuencias (por qué los históricos fallan)
  3. Soluciones modernas: AES-256 + TLS 1.3 + Tokenización + Hashing
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.caesar_cipher import demo_cesar_vs_aes
from src.transposition_cipher import demo_transposicion
from src.vigenere_cipher import demo_vigenere_y_otp
from src.frequency_analysis import demo_frecuencias
from src.encryption_aes import demo_cifrado_datos_reposo
from src.encryption_tls import demo_tls_datos_transito
from src.tokenization import demo_tokenizacion
from src.hashing_passwords import demo_hashing


def mostrar_arquitectura():
    print("\n" + "█" * 70)
    print("  TECHSHOP — PROTECCIÓN DE DATOS CON ENCRIPTACIÓN")
    print("  Basado en: 'Hacking Secret Ciphers with Python' - Al Sweigart")
    print("█" * 70)
    print("""
  ESTRUCTURA DEL ANÁLISIS:

  PARTE A — CIFRADOS HISTÓRICOS (Sweigart)
  ├── Cap. 6-7  : César      → 26 claves, roto en microsegundos
  ├── Cap. 8-10 : Transposición → vulnerable a análisis estadístico
  ├── Cap. 22   : Vigenère   → roto con Kasiski (Cap. 20)
  ├── Cap. 23   : One-Time Pad → perfecto pero impráctico
  └── Cap. 19-20: Análisis de frecuencias → rompe todos los anteriores

  PARTE B — SOLUCIONES MODERNAS (Estándares vigentes)
  ├── AES-256-GCM    → datos en reposo (BD, archivos)   [PCI-DSS 3.4]
  ├── TLS 1.3        → datos en tránsito (HTTPS)        [PCI-DSS 4.2.1]
  ├── Tokenización   → reducir alcance PCI-DSS del PAN
  └── PBKDF2-SHA256  → hashing de contraseñas           [OWASP 2023]

  ┌─────────────────────────────────────────────────────────────┐
  │              ARQUITECTURA DE SEGURIDAD TECHSHOP             │
  │                                                             │
  │  [CLIENTE]  ←──TLS 1.3──→  [SERVIDOR]  ←──mTLS──→ [APIs]  │
  │                                 │                          │
  │                          AES-256-GCM                       │
  │                                 │                          │
  │                    ┌────────────┴─────────────┐            │
  │                    │      BASE DE DATOS        │            │
  │                    │  (ciphertext ilegible)    │            │
  │                    └───────────────────────────┘            │
  └─────────────────────────────────────────────────────────────┘
""")


def main():
    mostrar_arquitectura()

    print("\n" + "▓" * 70)
    print("  PARTE A — CIFRADOS HISTÓRICOS DEL LIBRO DE SWEIGART")
    print("▓" * 70)
    demo_cesar_vs_aes()
    demo_transposicion()
    demo_vigenere_y_otp()
    demo_frecuencias()

    print("\n" + "▓" * 70)
    print("  PARTE B — SOLUCIONES MODERNAS PARA TECHSHOP")
    print("▓" * 70)
    demo_tls_datos_transito()
    demo_cifrado_datos_reposo()
    demo_tokenizacion()
    demo_hashing()

    print("\n" + "█" * 70)
    print("  DEMO COMPLETADO")
    print("  Ejecuta: python3 analysis/encryption_analysis.py")
    print("  Para ver el análisis completo de las preguntas del foro.")
    print("█" * 70 + "\n")


if __name__ == "__main__":
    main()
