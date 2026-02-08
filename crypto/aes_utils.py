from Crypto.Cipher import AES
import base64

def aes_encrypt(msg, key):
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(msg.encode())
    return base64.b64encode(ct).decode(), base64.b64encode(cipher.nonce).decode(), base64.b64encode(tag).decode()

def aes_decrypt(ct, nonce, key):
    cipher = AES.new(key, AES.MODE_GCM, nonce=base64.b64decode(nonce))
    return cipher.decrypt(base64.b64decode(ct)).decode()
