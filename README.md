<p align="center">
  <img src="assets/banner.png" alt="SMSLITE Banner" width="100%">
</p>

# SMSLITE

### Secure Messaging Application using Modern Cryptography

A secure messaging application implementing modern cryptographic mechanisms including **X25519**, **AES-GCM**, **HKDF** and **Digital Signatures**.

<p align="center">

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python)
![HTML5](https://img.shields.io/badge/HTML-5-orange?logo=html5)
![CSS3](https://img.shields.io/badge/CSS-3-blue?logo=css3)
![JavaScript](https://img.shields.io/badge/JavaScript-ES6-yellow?logo=javascript)
![MIT License](https://img.shields.io/badge/License-MIT-green)

</p>

---

## 📖 Overview

SMSLITE is a secure messaging application developed as part of the Professional Master's in Computer Science (Cybersecurity) at the **Université du Québec à Chicoutimi (UQAC)**.

The project demonstrates how modern cryptographic mechanisms can be combined to provide secure digital communications through authenticated encryption, secure key exchange and cryptographic key derivation.

SMSLITE was designed as an educational yet functional application, allowing users to establish secure sessions, exchange encrypted messages and understand the practical implementation of applied cryptography.

> **Academic Project**  
> This project was developed collaboratively as part of the Professional Master's in Computer Science (Cybersecurity) at UQAC.

---

## 🚀 Key Features

- 🔐 End-to-end secure messaging
- 🔑 X25519 key exchange
- 🛡️ AES-GCM authenticated encryption
- 🔄 HKDF key derivation
- ✍️ Digital signature verification
- 💻 Modern web interface

---

# 📸 Screenshots

## Main Interface

SMSLITE provides a clean and intuitive interface where authenticated users can establish secure conversations with online contacts. The application is also fully responsive, offering a consistent experience across desktop and mobile devices.

<p align="center">
<img src="docs/screenshots/main-interface.png" width="95%">
</p>

---

## Secure Messaging

Messages are encrypted using authenticated encryption (AES-256-GCM) after an ephemeral Diffie-Hellman (X25519) key exchange. Each encrypted message includes its nonce and authenticated ciphertext, illustrating how modern cryptography protects confidentiality and integrity.

<p align="center">
<img src="docs/screenshots/encrypted-chat.png" width="95%">
</p>

---

## Attack Laboratory

SMSLITE includes an educational attack laboratory demonstrating several classical attacks against weak cryptographic constructions. Users can interactively observe how message tampering and cryptographic weaknesses affect communication security.

<p align="center">
<img src="docs/screenshots/attack-laboratory.png" width="95%">
</p>

---

## Network Traffic Interception

The server simulation allows users to observe intercepted encrypted traffic travelling over an untrusted communication channel. Although ciphertext can be captured, confidential information remains protected when modern cryptographic algorithms are used correctly.

<p align="center">
<img src="docs/screenshots/traffic-interception.png" width="95%">
</p>

---

## AES-256-GCM Brute Force Demonstration

The brute-force simulation illustrates why AES-256-GCM remains computationally infeasible to break. Even after millions of attempts, the encrypted message cannot be recovered without the secret session key established through the Diffie-Hellman exchange.

<p align="center">
<img src="docs/screenshots/aes-bruteforce-failed.png" width="95%">
</p>

---

## XOR Encryption Demonstration

For comparison, SMSLITE also demonstrates how a weak XOR-based encryption can be broken almost instantly through brute force. This side-by-side comparison highlights the importance of using modern authenticated encryption algorithms instead of obsolete cryptographic techniques.

<p align="center">
<img src="docs/screenshots/xor-bruteforce-success.png" width="95%">
</p>

---

# 🏗️ Architecture

SMSLITE follows a client-server architecture designed to demonstrate modern end-to-end secure communications.

Although messages transit through a central server, the server **never possesses the cryptographic session keys** and therefore cannot decrypt user communications.

The application combines authenticated encryption, ephemeral key exchange and cryptographic key derivation to ensure confidentiality, integrity and forward secrecy.

<p align="center">
<img src="docs/SMSLITE_Architecture.png" width="90%">
</p>

---

# 📁 Project Structure

```text
SMSLITE/
│
├── assets/                 # Banner and project assets
│
├── build/                  # Build resources
│
├── docs/
│   ├── screenshots/        # README screenshots
│   ├── SMSLITE_Architecture.png
│   └── SMSLITE_Report.pdf
│
├── src/
│   ├── server.py           # Application server
│   └── static/
│       ├── index.html
│       ├── app.js
│       ├── style.css
│       └── vendor/
│
├── requirements.txt
├── LICENSE
├── .gitignore
└── README.md
```

---

# ⚙️ Technologies Used

| Category | Technologies |
|-----------|--------------|
| Programming Language | Python |
| Backend | Flask |
| Frontend | HTML5, CSS3, JavaScript |
| Cryptography | X25519, HKDF, AES-256-GCM |
| Security Concepts | End-to-End Encryption, Forward Secrecy, Digital Signatures |
| Networking | HTTP, Client-Server Architecture |
| Version Control | Git & GitHub |

---

# 🔐 Security Features

SMSLITE was designed to demonstrate several fundamental cybersecurity concepts through practical implementation.

### Secure Key Exchange

- Ephemeral Diffie-Hellman (X25519)
- Unique session key for every conversation
- Forward Secrecy

### Authenticated Encryption

- AES-256-GCM
- Confidentiality
- Integrity
- Authentication

### Key Derivation

- HKDF
- Independent cryptographic session keys
- Secure key expansion

### Attack Demonstrations

- Ciphertext modification
- Bit-flipping attack
- Brute-force attack
- Traffic interception
- Weak XOR encryption

---

# 🔄 How SMSLITE Works

The communication workflow is summarized below.

1. Two users establish a secure session.
2. An ephemeral Diffie-Hellman (X25519) exchange generates a shared secret.
3. HKDF derives a unique AES-256 session key.
4. Messages are encrypted using AES-256-GCM.
5. Ciphertexts travel through the server.
6. The server stores and forwards encrypted data but never accesses plaintext.
7. The recipient decrypts and authenticates the message using the negotiated session key.

This architecture ensures that only communicating users can access message contents.

---

# 🎓 Academic Context

SMSLITE was developed as part of the **Professional Master's in Computer Science (Cybersecurity)** at the **Université du Québec à Chicoutimi (UQAC)**.

The objective of the project was to design and implement a secure messaging application demonstrating the practical use of modern cryptographic mechanisms, secure communications and attack simulations in an educational environment.

Rather than focusing solely on theoretical concepts, the project emphasizes hands-on implementation of applied cryptography and secure software engineering principles.

---

# 👥 Project Team

This project was developed collaboratively.

**Team Members**

- Aaron **ABAVI**
- Alicia HUMBLOT
- Guy KUEDJEU

---

# 👨‍💻 My Contributions

As part of this collaborative project, I contributed to several key aspects of the application, including:

- Application architecture and software design
- Cryptographic implementation and integration
- Backend development
- Frontend improvements
- Security demonstrations and attack simulations
- Technical documentation
- Testing and debugging
- Project presentation

---

# 🎯 Learning Outcomes

This project significantly strengthened my understanding of modern applied cryptography and secure software development.

Through SMSLITE, I gained practical experience with:

- Secure key exchange using X25519
- Authenticated encryption with AES-256-GCM
- Cryptographic key derivation using HKDF
- Forward Secrecy
- Secure client-server architecture
- Traffic interception analysis
- Cryptographic attack demonstrations
- Secure application design
- Technical documentation and collaborative software development

---

# 🚀 Future Improvements

Potential future developments include:

- User authentication with persistent accounts
- Contact management
- File encryption and secure file transfer
- Group conversations
- Push notifications
- Message history encryption
- Docker deployment
- REST API documentation
- Automated testing
- Continuous Integration (GitHub Actions)

---

# 📚 References

The implementation and design of SMSLITE were inspired by modern cryptographic standards and cybersecurity best practices.

- RFC 7748 - Elliptic Curves for Security
- RFC 5869 - HKDF
- NIST Cryptographic Standards
- OWASP Secure Coding Practices
- Python Cryptography Library Documentation

---

# 📄 License

This project is distributed under the **MIT License**.

See the [LICENSE](LICENSE) file for more information.

---

# 👤 Author

## Aaron **ABAVI**

Professional Master's Student in Computer Science (Cybersecurity)

Université du Québec à Chicoutimi (UQAC)

**Areas of Interest**

- Defensive Cybersecurity
- Vulnerability Management
- Security Operations (SIEM)
- Applied Cryptography
- Threat Detection
- Secure Software Development

📧 aronabavi08@gmail.com

💼 LinkedIn

https://linkedin.com/in/aaronabavi

💻 GitHub

https://github.com/aaronabavi09

---

⭐ If you found this project interesting, feel free to leave a star on the repository.
