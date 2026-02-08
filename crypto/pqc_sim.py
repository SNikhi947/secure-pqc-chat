from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256

def generate_pqc_secret():
    entropy = get_random_bytes(64)
    return SHA256.new(entropy).digest()
