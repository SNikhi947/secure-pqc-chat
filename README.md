# Secure PQC Chat 

A quantum-resistant messaging application that implements a **Hybrid Cryptographic Framework**. It combines classical **RSA-2048** with the Post-Quantum algorithm **CRYSTALS-Kyber** to ensure security against both current and future quantum threats.

##  Features
* **Hybrid Encryption:** Messages are secured using a KEM (Key Encapsulation Mechanism) approach.
* **Real-time Messaging:** Instant communication with a secure dashboard.
* **Modern UI:** Dark-mode interface designed for clarity and ease of use.
* **Secure Identity:** User authentication and session management.

##  Tech Stack
* **Backend:** Python, Flask
* **Cryptography:** `pycryptodome` (RSA), `liboqs-python` (Kyber)
* **Frontend:** HTML5, CSS3, JavaScript (Vanilla)
* **Database:** SQLite (Default)

##  Installation

1.  **Clone the repo:**
    ```bash
    git clone [(https://github.com/SNikhi947/secure-pqc-chat.git)](https://github.com/SNikhi947/secure-pqc-chat.git)
    cd secure-pqc-chat
    ```

2.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

3.  **Run the application:**
    ```bash
    python app.py
    ```

4.  **Access:**
    Open your browser and go to `http://127.0.0.1:5000`

## Security Mechanism
The application generates a shared secret using **Kyber-1024** (Post-Quantum) and wraps it with **RSA-2048** (Classical) to establish a secure channel for message exchange.

---
*Created by S Nikhil Kumar*
