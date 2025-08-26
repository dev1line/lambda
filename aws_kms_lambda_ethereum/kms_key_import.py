#  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
#  SPDX-License-Identifier: MIT-0

import os
import boto3
import base64
import hashlib
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.padding import OAEP, MGF1
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidKey
from dotenv import load_dotenv
import logging

# Load environment variables
load_dotenv()

logger = logging.getLogger(__name__)


def get_private_key_from_env() -> str:
    """Get private key from environment variable"""
    private_key_hex = os.getenv('PRIVATE_KEY')
    if not private_key_hex:
        raise ValueError("PRIVATE_KEY environment variable is required")
    
    # Remove 0x prefix if present
    if private_key_hex.startswith('0x'):
        private_key_hex = private_key_hex[2:]
    
    return private_key_hex


def generate_private_key_hash(private_key_hex: str) -> str:
    """Generate a unique hash for the private key to use as tag value"""
    # Create SHA256 hash of the private key for tagging
    private_key_bytes = bytes.fromhex(private_key_hex)
    key_hash = hashlib.sha256(private_key_bytes).hexdigest()[:16]  # Use first 16 chars
    return key_hash


def find_existing_key_by_tag(kms_client, private_key_hash: str) -> str:
    """Find existing KMS key with matching private key hash tag"""
    try:
        # List all keys
        paginator = kms_client.get_paginator('list_keys')
        
        for page in paginator.paginate():
            for key in page['Keys']:
                key_id = key['KeyId']
                
                try:
                    # Check if key is ECC_SECG_P256K1 and EXTERNAL origin
                    key_metadata = kms_client.describe_key(KeyId=key_id)['KeyMetadata']
                    
                    if (key_metadata.get('KeySpec') == 'ECC_SECG_P256K1' and 
                        key_metadata.get('Origin') == 'EXTERNAL' and
                        key_metadata.get('KeyState') == 'Enabled'):
                        
                        # Check tags
                        try:
                            tags_response = kms_client.list_resource_tags(KeyId=key_id)
                            tags = tags_response.get('Tags', [])
                            
                            for tag in tags:
                                if (tag['TagKey'] == 'PrivateKeyHash' and 
                                    tag['TagValue'] == private_key_hash):
                                    logger.info(f"Found existing key with matching tag: {key_id}")
                                    return key_id
                                    
                        except Exception as tag_error:
                            logger.debug(f"Could not get tags for key {key_id}: {tag_error}")
                            continue
                            
                except Exception as key_error:
                    logger.debug(f"Could not describe key {key_id}: {key_error}")
                    continue
        
        return None
        
    except Exception as e:
        logger.error(f"Error finding existing key: {e}")
        return None


def hex_to_private_key(private_key_hex: str):
    """Convert hex private key to cryptography private key object for secp256k1"""
    try:
        # Convert hex to integer
        private_key_int = int(private_key_hex, 16)
        
        # Create secp256k1 private key
        private_key = ec.derive_private_key(
            private_key_int, 
            ec.SECP256K1(), 
            default_backend()
        )
        return private_key
    except Exception as e:
        raise ValueError(f"Invalid private key format: {e}")


def create_kms_key_with_import(kms_client, key_description: str = "Imported Ethereum Key", private_key_hash: str = None):
    """Create a KMS key with external origin for importing key material"""
    try:
        # Prepare tags
        tags = [
            {
                'TagKey': 'Purpose',
                'TagValue': 'EthereumSigning'
            },
            {
                'TagKey': 'CreatedBy',
                'TagValue': 'aws-kms-ethereum-accounts'
            }
        ]
        
        if private_key_hash:
            tags.append({
                'TagKey': 'PrivateKeyHash',
                'TagValue': private_key_hash
            })
        
        response = kms_client.create_key(
            KeyUsage='SIGN_VERIFY',
            KeySpec='ECC_SECG_P256K1',
            Origin='EXTERNAL',
            Description=key_description,
            Tags=tags
        )
        return response['KeyMetadata']['KeyId']
    except Exception as e:
        logger.error(f"Failed to create KMS key: {e}")
        raise


def get_import_parameters(kms_client, key_id: str):
    """Get parameters for importing key material"""
    try:
        response = kms_client.get_parameters_for_import(
            KeyId=key_id,
            WrappingAlgorithm='RSAES_OAEP_SHA_256',
            WrappingKeySpec='RSA_2048'
        )
        return response['PublicKey'], response['ImportToken']
    except Exception as e:
        logger.error(f"Failed to get import parameters: {e}")
        raise


def encrypt_private_key(private_key, public_key_der: bytes) -> bytes:
    """Encrypt private key for KMS import"""
    try:
        # Serialize private key to DER format (PKCS#8)
        private_key_der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        # Load the wrapping public key
        wrapping_public_key = serialization.load_der_public_key(
            public_key_der, 
            backend=default_backend()
        )
        
        # Encrypt the private key using RSA-OAEP
        encrypted_key_material = wrapping_public_key.encrypt(
            private_key_der,
            OAEP(
                mgf=MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        return encrypted_key_material
    except Exception as e:
        logger.error(f"Failed to encrypt private key: {e}")
        raise


def import_key_material(kms_client, key_id: str, encrypted_key_material: bytes, import_token: bytes):
    """Import encrypted key material into KMS"""
    try:
        response = kms_client.import_key_material(
            KeyId=key_id,
            ImportToken=import_token,
            EncryptedKeyMaterial=encrypted_key_material,
            ExpirationModel='KEY_MATERIAL_DOES_NOT_EXPIRE'
        )
        return response
    except Exception as e:
        logger.error(f"Failed to import key material: {e}")
        raise


def import_private_key_to_kms(private_key_hex: str = None, key_description: str = "Imported Ethereum Key") -> str:
    """
    Complete process to import a private key into AWS KMS
    Returns the KMS Key ID
    """
    # Get private key from env if not provided
    if not private_key_hex:
        private_key_hex = get_private_key_from_env()
    
    # Generate hash for the private key
    private_key_hash = generate_private_key_hash(private_key_hex)
    logger.info(f"Generated private key hash: {private_key_hash}")
    
    # Initialize KMS client
    kms_client = boto3.client('kms')
    
    # Step 1: Check if key already exists
    existing_key_id = find_existing_key_by_tag(kms_client, private_key_hash)
    if existing_key_id:
        logger.info(f"Found existing KMS key with same private key: {existing_key_id}")
        return existing_key_id
    
    # Convert hex to private key object
    private_key = hex_to_private_key(private_key_hex)
    
    # Step 2: Create new KMS key with external origin
    key_id = create_kms_key_with_import(kms_client, key_description, private_key_hash)
    logger.info(f"Created new KMS key with ID: {key_id}")
    
    try:
        # Step 3: Get import parameters
        public_key_der, import_token = get_import_parameters(kms_client, key_id)
        logger.info("Retrieved import parameters")
        
        # Step 4: Encrypt private key
        encrypted_key_material = encrypt_private_key(private_key, public_key_der)
        logger.info("Encrypted private key material")
        
        # Step 5: Import key material
        import_key_material(kms_client, key_id, encrypted_key_material, import_token)
        logger.info(f"Successfully imported key material to KMS key: {key_id}")
        
        return key_id
        
    except Exception as e:
        # If import fails, delete the created key
        try:
            kms_client.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
            logger.warning(f"Scheduled deletion of failed KMS key: {key_id}")
        except Exception as delete_error:
            logger.error(f"Failed to schedule deletion of KMS key: {delete_error}")
        
        raise e


def describe_kms_key(kms_client, key_id: str):
    """Get detailed information about a KMS key"""
    try:
        response = kms_client.describe_key(KeyId=key_id)
        key_metadata = response['KeyMetadata']
        
        return {
            'KeyId': key_metadata['KeyId'],
            'KeySpec': key_metadata['KeySpec'],
            'KeyUsage': key_metadata['KeyUsage'],
            'Origin': key_metadata['Origin'],
            'KeyState': key_metadata['KeyState'],
            'Enabled': key_metadata['Enabled']
        }
    except Exception as e:
        logger.error(f"Failed to describe KMS key: {e}")
        raise


if __name__ == "__main__":
    # For testing
    logging.basicConfig(level=logging.INFO)
    try:
        key_id = import_private_key_to_kms()
        print(f"Successfully imported private key to KMS. Key ID: {key_id}")
        
        # Verify the key
        kms_client = boto3.client('kms')
        key_info = describe_kms_key(kms_client, key_id)
        print(f"Key info: {key_info}")
        
    except Exception as e:
        print(f"Error: {e}")
