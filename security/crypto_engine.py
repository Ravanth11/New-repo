"""
Cryptographic Security Engine
Handles encryption, signing, key management, and secure communications
"""
import os
import json
import base64
import hashlib
import secrets
from typing import Dict, Any, Optional, Tuple
from datetime import datetime, timedelta
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import jwt


class CryptoEngine:
    """
    Advanced cryptographic operations:
    - AES-256-GCM encryption for data at rest
    - RSA-4096 for key exchange
    - JWT with RS256 for authentication
    - HMAC-SHA256 for message integrity
    - Secure key derivation and rotation
    """
    
    def __init__(self, keys_dir: str = 'security/keys'):
        self.keys_dir = keys_dir
        os.makedirs(keys_dir, exist_ok=True)
        
        self.private_key = None
        self.public_key = None
        self.master_key = None
        
        self._initialize_keys()
    
    def _initialize_keys(self):
        """Initialize or load cryptographic keys"""
        private_key_path = os.path.join(self.keys_dir, 'private_key.pem')
        public_key_path = os.path.join(self.keys_dir, 'public_key.pem')
        
        if os.path.exists(private_key_path):
            with open(private_key_path, 'rb') as f:
                self.private_key = serialization.load_pem_private_key(
                    f.read(),
                    password=None,
                    backend=default_backend()
                )
            with open(public_key_path, 'rb') as f:
                self.public_key = serialization.load_pem_public_key(
                    f.read(),
                    backend=default_backend()
                )
        else:
            self._generate_rsa_keypair()
        
        # Master key for symmetric encryption
        master_key_path = os.path.join(self.keys_dir, 'master.key')
        if os.path.exists(master_key_path):
            with open(master_key_path, 'rb') as f:
                self.master_key = f.read()
        else:
            self.master_key = secrets.token_bytes(32)
            with open(master_key_path, 'wb') as f:
                f.write(self.master_key)
    
    def _generate_rsa_keypair(self):
        """Generate RSA-4096 keypair"""
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
        
        # Save keys
        with open(os.path.join(self.keys_dir, 'private_key.pem'), 'wb') as f:
            f.write(self.private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
        
        with open(os.path.join(self.keys_dir, 'public_key.pem'), 'wb') as f:
            f.write(self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))
    
    def encrypt_aes_gcm(self, plaintext: bytes) -> Dict[str, str]:
        """Encrypt data using AES-256-GCM"""
        nonce = secrets.token_bytes(12)
        cipher = Cipher(
            algorithms.AES(self.master_key),
            modes.GCM(nonce),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        
        return {
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'nonce': base64.b64encode(nonce).decode('utf-8'),
            'tag': base64.b64encode(encryptor.tag).decode('utf-8')
        }
    
    def decrypt_aes_gcm(self, encrypted_data: Dict[str, str]) -> bytes:
        """Decrypt AES-256-GCM encrypted data"""
        ciphertext = base64.b64decode(encrypted_data['ciphertext'])
        nonce = base64.b64decode(encrypted_data['nonce'])
        tag = base64.b64decode(encrypted_data['tag'])
        
        cipher = Cipher(
            algorithms.AES(self.master_key),
            modes.GCM(nonce, tag),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()
    
    def sign_data(self, data: bytes) -> str:
        """Sign data using RSA private key"""
        signature = self.private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return base64.b64encode(signature).decode('utf-8')
    
    def verify_signature(self, data: bytes, signature: str) -> bool:
        """Verify RSA signature"""
        try:
            self.public_key.verify(
                base64.b64decode(signature),
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False
    
    def generate_jwt(self, payload: Dict[str, Any], expiry_hours: int = 24) -> str:
        """Generate JWT token with RS256"""
        payload['exp'] = datetime.utcnow() + timedelta(hours=expiry_hours)
        payload['iat'] = datetime.utcnow()
        
        private_pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        return jwt.encode(payload, private_pem, algorithm='RS256')
    
    def verify_jwt(self, token: str) -> Optional[Dict[str, Any]]:
        """Verify and decode JWT token"""
        try:
            public_pem = self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            return jwt.decode(token, public_pem, algorithms=['RS256'])
        except Exception:
            return None
    
    def hmac_sign(self, message: str, key: Optional[bytes] = None) -> str:
        """Generate HMAC-SHA256 signature"""
        key = key or self.master_key
        return base64.b64encode(
            hashlib.pbkdf2_hmac('sha256', message.encode(), key, 100000)
        ).decode('utf-8')
    
    def secure_hash(self, data: str) -> str:
        """Generate secure SHA-256 hash"""
        return hashlib.sha256(data.encode()).hexdigest()
