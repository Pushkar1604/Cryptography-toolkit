
import hashlib
import hmac
import base64
import json
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import jwt
from datetime import datetime, timedelta

class CryptoToolkit:
    def __init__(self):
        self.supported_hashes = ['md5', 'sha1', 'sha256', 'sha512']
    
    def compute_hash(self, data, algorithm='sha256'):
        if algorithm == 'md5':
            return hashlib.md5(data.encode()).hexdigest()
        elif algorithm == 'sha1':
            return hashlib.sha1(data.encode()).hexdigest()
        elif algorithm == 'sha256':
            return hashlib.sha256(data.encode()).hexdigest()
        elif algorithm == 'sha512':
            return hashlib.sha512(data.encode()).hexdigest()
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    def generate_aes_key(self):
        return Fernet.generate_key()
    
    def aes_encrypt(self, message, key=None):
        if key is None:
            key = self.generate_aes_key()
        fernet = Fernet(key)
        encrypted = fernet.encrypt(message.encode())
        return encrypted, key
    
    def aes_decrypt(self, encrypted_message, key):
        fernet = Fernet(key)
        decrypted = fernet.decrypt(encrypted_message)
        return decrypted.decode()
    
    def generate_rsa_keypair(self):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()
        
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return private_pem, public_pem

class JWTAnalyzer:
    def decode_jwt(self, token):
        try:
            decoded = jwt.decode(token, options={"verify_signature": False})
            return decoded
        except Exception as e:
            return {"error": str(e)}

def main():
    toolkit = CryptoToolkit()
    jwt_analyzer = JWTAnalyzer()
    
    print("Cryptography Toolkit Demo")
    print("=" * 50)
    
    # Hashing demo
    message = "Hello, World!"
    print(f"\n1. Hashing Demo:")
    for algo in ['md5', 'sha1', 'sha256']:
        hash_val = toolkit.compute_hash(message, algo)
        print(f"{algo.upper()}: {hash_val}")
    
    # AES Demo
    print(f"\n2. AES Encryption Demo:")
    encrypted, key = toolkit.aes_encrypt("Secret message")
    decrypted = toolkit.aes_decrypt(encrypted, key)
    print(f"Encrypted: {encrypted}")
    print(f"Decrypted: {decrypted}")

if __name__ == "__main__":
    main()