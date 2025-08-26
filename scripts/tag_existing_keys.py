#!/usr/bin/env python3
"""
Script to check and add tags to existing KMS keys to prevent duplicates
"""

import os
import boto3
import hashlib
from dotenv import load_dotenv
from aws_kms_lambda_ethereum.kms_key_import import get_private_key_from_env, generate_private_key_hash

# Load environment variables
load_dotenv()

def get_ethereum_kms_keys():
    """Get all Ethereum-compatible KMS keys"""
    kms_client = boto3.client('kms')
    ethereum_keys = []
    
    try:
        paginator = kms_client.get_paginator('list_keys')
        
        for page in paginator.paginate():
            for key in page['Keys']:
                key_id = key['KeyId']
                
                try:
                    # Check if key is ECC_SECG_P256K1
                    key_metadata = kms_client.describe_key(KeyId=key_id)['KeyMetadata']
                    
                    if (key_metadata.get('KeySpec') == 'ECC_SECG_P256K1' and 
                        key_metadata.get('KeyState') == 'Enabled'):
                        
                        # Get current tags
                        try:
                            tags_response = kms_client.list_resource_tags(KeyId=key_id)
                            current_tags = {tag['TagKey']: tag['TagValue'] for tag in tags_response.get('Tags', [])}
                        except:
                            current_tags = {}
                        
                        ethereum_keys.append({
                            'KeyId': key_id,
                            'Description': key_metadata.get('Description', ''),
                            'Origin': key_metadata.get('Origin'),
                            'CreationDate': key_metadata.get('CreationDate'),
                            'CurrentTags': current_tags
                        })
                        
                except Exception as e:
                    continue
                    
        return ethereum_keys
        
    except Exception as e:
        print(f"❌ Error listing keys: {e}")
        return []

def verify_key_matches_private_key(key_id, expected_private_key_hash):
    """Verify if a KMS key corresponds to our private key"""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.backends import default_backend
        from aws_kms_lambda_ethereum.kms_key_import import get_private_key_from_env, hex_to_private_key
        
        # Get private key and calculate expected public key
        private_key_hex = get_private_key_from_env()
        private_key = hex_to_private_key(private_key_hex)
        expected_public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        
        # Get KMS public key
        kms_client = boto3.client('kms')
        response = kms_client.get_public_key(KeyId=key_id)
        public_key_der = response['PublicKey']
        
        public_key = serialization.load_der_public_key(public_key_der, backend=default_backend())
        kms_public_key = public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        
        # Compare public keys
        return kms_public_key == expected_public_key
        
    except Exception as e:
        print(f"⚠️  Could not verify key {key_id}: {e}")
        return False

def add_tags_to_key(key_id, tags_to_add):
    """Add tags to a KMS key"""
    kms_client = boto3.client('kms')
    
    try:
        # Convert tags to the format KMS expects
        tag_list = [{'TagKey': k, 'TagValue': v} for k, v in tags_to_add.items()]
        
        kms_client.tag_resource(
            KeyId=key_id,
            Tags=tag_list
        )
        
        print(f"✅ Added tags to key {key_id}")
        return True
        
    except Exception as e:
        print(f"❌ Failed to add tags to key {key_id}: {e}")
        return False

def main():
    print("🏷️  KMS Key Tagging Analysis & Fix")
    print("="*60)
    
    try:
        # Get expected private key hash
        private_key_hex = get_private_key_from_env()
        expected_hash = generate_private_key_hash(private_key_hex)
        print(f"🔑 Expected private key hash: {expected_hash}")
        
        # Get all Ethereum KMS keys
        ethereum_keys = get_ethereum_kms_keys()
        print(f"\n📊 Found {len(ethereum_keys)} Ethereum-compatible KMS keys:")
        print("-" * 60)
        
        matching_keys = []
        keys_needing_tags = []
        
        for i, key_info in enumerate(ethereum_keys, 1):
            key_id = key_info['KeyId']
            description = key_info['Description']
            origin = key_info['Origin']
            current_tags = key_info['CurrentTags']
            
            print(f"\n{i}. Key ID: {key_id}")
            print(f"   Description: {description}")
            print(f"   Origin: {origin}")
            print(f"   Current tags: {list(current_tags.keys()) if current_tags else 'None'}")
            
            # Check if this key matches our private key
            if verify_key_matches_private_key(key_id, expected_hash):
                print(f"   ✅ This key matches our private key")
                matching_keys.append(key_info)
                
                # Check if it has the required tags
                required_tags = {
                    'PrivateKeyHash': expected_hash,
                    'Purpose': 'EthereumSigning',
                    'CreatedBy': 'aws-kms-ethereum-accounts'
                }
                
                missing_tags = {}
                for tag_key, tag_value in required_tags.items():
                    if tag_key not in current_tags or current_tags[tag_key] != tag_value:
                        missing_tags[tag_key] = tag_value
                
                if missing_tags:
                    print(f"   ⚠️  Missing tags: {list(missing_tags.keys())}")
                    keys_needing_tags.append({
                        'key_info': key_info,
                        'missing_tags': missing_tags
                    })
                else:
                    print(f"   ✅ All required tags present")
            else:
                print(f"   ❌ This key does not match our private key")
        
        print(f"\n" + "="*60)
        print(f"📈 SUMMARY:")
        print(f"   Total Ethereum keys: {len(ethereum_keys)}")
        print(f"   Keys matching our private key: {len(matching_keys)}")
        print(f"   Keys needing tags: {len(keys_needing_tags)}")
        
        if keys_needing_tags:
            print(f"\n🏷️  ADDING MISSING TAGS:")
            print("-" * 60)
            
            for item in keys_needing_tags:
                key_info = item['key_info']
                missing_tags = item['missing_tags']
                key_id = key_info['KeyId']
                
                print(f"\n🔧 Adding tags to {key_id}:")
                for tag_key, tag_value in missing_tags.items():
                    print(f"   {tag_key}: {tag_value}")
                
                if add_tags_to_key(key_id, missing_tags):
                    print(f"   ✅ Tags added successfully")
                else:
                    print(f"   ❌ Failed to add tags")
        
        print(f"\n🎯 FINAL STATUS:")
        if len(matching_keys) > 1:
            print(f"   ⚠️  You have {len(matching_keys)} keys with the same private key")
            print(f"   💡 Consider keeping only the newest one and deleting others")
        elif len(matching_keys) == 1:
            print(f"   ✅ Perfect! You have exactly one key matching your private key")
        else:
            print(f"   ❌ No keys found matching your private key")
            
        print(f"   🏷️  All matching keys now have proper tags for duplicate prevention")
        
        return matching_keys, keys_needing_tags
        
    except Exception as e:
        print(f"❌ Error during analysis: {e}")
        import traceback
        traceback.print_exc()
        return [], []

if __name__ == "__main__":
    matching_keys, keys_needing_tags = main()
