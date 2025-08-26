#!/usr/bin/env python3
"""
Script to verify KMS keys and compare their public keys with the imported private key
"""

import os
import boto3
import hashlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend
from dotenv import load_dotenv
from aws_kms_lambda_ethereum.kms_key_import import get_private_key_from_env, hex_to_private_key

# Load environment variables
load_dotenv()

def get_public_key_from_private_key(private_key_hex: str):
    """Get public key from private key hex"""
    private_key = hex_to_private_key(private_key_hex)
    public_key = private_key.public_key()
    
    # Get uncompressed public key bytes
    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )
    
    return public_key_bytes

def get_kms_public_key(kms_client, key_id: str):
    """Get public key from KMS key"""
    try:
        response = kms_client.get_public_key(KeyId=key_id)
        public_key_der = response['PublicKey']
        
        # Load the DER-encoded public key
        public_key = serialization.load_der_public_key(public_key_der, backend=default_backend())
        
        # Get uncompressed public key bytes
        public_key_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        
        return public_key_bytes
        
    except Exception as e:
        print(f"Error getting public key for {key_id}: {e}")
        return None

def list_ethereum_kms_keys(kms_client):
    """List all KMS keys that look like Ethereum keys"""
    ethereum_keys = []
    
    try:
        paginator = kms_client.get_paginator('list_keys')
        
        for page in paginator.paginate():
            for key in page['Keys']:
                key_id = key['KeyId']
                
                try:
                    # Check if key is ECC_SECG_P256K1 and EXTERNAL origin
                    key_metadata = kms_client.describe_key(KeyId=key_id)['KeyMetadata']
                    
                    if (key_metadata.get('KeySpec') == 'ECC_SECG_P256K1' and 
                        key_metadata.get('KeyState') == 'Enabled'):
                        
                        # Get tags if available
                        tags = {}
                        try:
                            tags_response = kms_client.list_resource_tags(KeyId=key_id)
                            for tag in tags_response.get('Tags', []):
                                tags[tag['TagKey']] = tag['TagValue']
                        except:
                            pass
                        
                        ethereum_keys.append({
                            'KeyId': key_id,
                            'Description': key_metadata.get('Description', ''),
                            'Origin': key_metadata.get('Origin'),
                            'Tags': tags
                        })
                        
                except Exception as e:
                    continue
                    
        return ethereum_keys
        
    except Exception as e:
        print(f"Error listing keys: {e}")
        return []

def verify_keys():
    """Main function to verify and compare keys"""
    print("🔍 Verifying KMS Keys vs Private Key...")
    print("=" * 50)
    
    try:
        # Get private key from environment
        private_key_hex = get_private_key_from_env()
        print(f"📋 Private Key Hash: {hashlib.sha256(bytes.fromhex(private_key_hex)).hexdigest()[:16]}")
        
        # Get expected public key from private key
        expected_public_key = get_public_key_from_private_key(private_key_hex)
        print(f"🔑 Expected Public Key (full): {expected_public_key.hex()}")
        print(f"🔑 Expected Public Key (length): {len(expected_public_key)} bytes")
        
        # Initialize KMS client
        kms_client = boto3.client('kms')
        
        # List all Ethereum-like KMS keys
        ethereum_keys = list_ethereum_kms_keys(kms_client)
        print(f"\n📊 Found {len(ethereum_keys)} Ethereum-compatible KMS keys:")
        print("-" * 50)
        
        matches = []
        
        for i, key_info in enumerate(ethereum_keys, 1):
            key_id = key_info['KeyId']
            description = key_info['Description']
            origin = key_info['Origin']
            tags = key_info['Tags']
            
            print(f"\n{i}. Key ID: {key_id}")
            print(f"   Description: {description}")
            print(f"   Origin: {origin}")
            
            # Show relevant tags
            if 'PrivateKeyHash' in tags:
                print(f"   Private Key Hash Tag: {tags['PrivateKeyHash']}")
            if 'Purpose' in tags:
                print(f"   Purpose: {tags['Purpose']}")
            
            # Get KMS public key
            kms_public_key = get_kms_public_key(kms_client, key_id)
            
            if kms_public_key:
                print(f"   KMS Public Key (full): {kms_public_key.hex()}")
                print(f"   KMS Public Key (length): {len(kms_public_key)} bytes")
                
                # Compare with expected public key
                if kms_public_key == expected_public_key:
                    print(f"   ✅ MATCH! This key corresponds to your private key")
                    matches.append(key_info)
                else:
                    print(f"   ❌ No match - different public key")
                    print(f"   Expected: {expected_public_key.hex()}")
                    print(f"   Got:      {kms_public_key.hex()}")
            else:
                print(f"   ⚠️  Could not retrieve public key")
        
        print("\n" + "=" * 50)
        print(f"📈 Summary:")
        print(f"   Total KMS keys checked: {len(ethereum_keys)}")
        print(f"   Keys matching your private key: {len(matches)}")
        
        if len(matches) > 1:
            print(f"   ⚠️  Warning: Found {len(matches)} keys with the same private key!")
            print(f"   🧹 Consider cleaning up duplicate keys")
        elif len(matches) == 1:
            print(f"   ✅ Perfect! Found exactly one matching key")
        else:
            print(f"   ❌ No matching keys found")
            
        return matches
        
    except Exception as e:
        print(f"❌ Error during verification: {e}")
        return []

if __name__ == "__main__":
    matches = verify_keys()
    
    if matches:
        print(f"\n🎯 Recommended key to use:")
        for match in matches:
            print(f"   Key ID: {match['KeyId']}")
            if 'PrivateKeyHash' in match['Tags']:
                print(f"   Hash: {match['Tags']['PrivateKeyHash']}")
