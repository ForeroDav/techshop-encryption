# TechShop - Proyecto de Protección de Datos con Encriptación

## Descripción
Proyecto demostrativo que responde el caso de estudio sobre protección de datos en TechShop,
implementando ejemplos reales de encriptación con la librería estándar de Python (sin dependencias externas).

## Estructura del Proyecto
```
techshop-encryption/
├── README.md
├── src/
│   ├── encryption_aes.py        # Simulación de AES-256 (datos en reposo)
│   ├── encryption_tls.py        # Demostración de TLS/HTTPS (datos en tránsito)
│   ├── hashing_passwords.py     # Hashing seguro con PBKDF2/bcrypt conceptual
│   ├── tokenization.py          # Tokenización de tarjetas de crédito (PCI-DSS)
│   └── techshop_demo.py         # Demo integrado del sistema completo
├── analysis/
│   └── encryption_analysis.py   # Análisis y reporte de las preguntas del caso
└── requirements.txt
```

## Ejecución
```bash
python3 src/techshop_demo.py          # Demo completo
python3 analysis/encryption_analysis.py  # Análisis teórico con ejemplos
```

## Librerías utilizadas
- `hashlib` - Funciones hash criptográficas (SHA-256, PBKDF2)
- `hmac`    - Códigos de autenticación de mensajes
- `secrets` - Generación criptográficamente segura de valores aleatorios
- `ssl`     - Contexto TLS/SSL nativo
- `base64`  - Codificación para transporte de datos cifrados
- `os`      - Generación de bytes aleatorios seguros (os.urandom)
