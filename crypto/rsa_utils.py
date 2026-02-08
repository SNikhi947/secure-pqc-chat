from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
import base64

def generate_rsa_keys():
    key = RSA.generate(2048)
    return key.publickey().export_key().decode(), key.export_key().decode()

def encrypt_private_key(priv, password):
    key = SHA256.new(password.encode()).digest()
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(priv.encode())
    return base64.b64encode(cipher.nonce + tag + ciphertext).decode()

def decrypt_private_key(enc, password):
    raw = base64.b64decode(enc)
    nonce = raw[:16]
    tag = raw[16:32]
    ciphertext = raw[32:]
    key = SHA256.new(password.encode()).digest()
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag).decode()

# NEW: Encrypt the session key so the receiver can read it
def rsa_encrypt_session_key(session_key, receiver_pub_key_pem):
    recipient_key = RSA.import_key(receiver_pub_key_pem)
    cipher_rsa = PKCS1_OAEP.new(recipient_key)
    enc_session_key = cipher_rsa.encrypt(session_key)
    return base64.b64encode(enc_session_key).decode()

# NEW: Decrypt the session key using my private key
def rsa_decrypt_session_key(enc_session_key_b64, my_private_key_pem):
    private_key = RSA.import_key(my_private_key_pem)
    cipher_rsa = PKCS1_OAEP.new(private_key)
    return cipher_rsa.decrypt(base64.b64decode(enc_session_key_b64))