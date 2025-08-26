# AWS KMS Private Key Import Guide

This guide explains how to import your own private key into AWS KMS instead of generating a new key.

## Overview

The modified implementation allows you to:

1. Store your private key in a `.env` file
2. Import it into AWS KMS with the correct specifications for Ethereum
3. Use the imported KMS key for signing and public key operations
4. Verify key specifications using `describe-key` before operations

## Setup Instructions

### 1. Create Environment File

Create a `.env` file in the project root:

```bash
# Private key for KMS import (64 character hex string without 0x prefix)
PRIVATE_KEY=your_private_key_here_without_0x_prefix

# Optional: Ethereum network for testing
ETH_NETWORK=sepolia
```

**Important Notes:**

- Private key must be a 64-character hexadecimal string
- Do NOT include the `0x` prefix
- Keep your `.env` file secure and never commit it to version control

### 2. Install Dependencies

Install the required Python packages:

```bash
pip install -r requirements.txt
```

New dependencies added:

- `python-dotenv>=1.0.0` - For loading environment variables
- `cryptography>=41.0.0` - For cryptographic operations

### 3. Test Key Import (Optional)

Test the import functionality before deployment:

```bash
python test_kms_import.py
```

This will:

- Validate your private key format
- Import it to KMS with correct specifications
- Verify the key using `describe-key`
- Calculate the corresponding Ethereum address

### 4. Deploy with CDK

Deploy the stack as usual:

```bash
cdk deploy
```

The CDK stack will automatically:

- Detect the `PRIVATE_KEY` environment variable
- Import your private key to KMS instead of creating a new key
- Configure Lambda functions to use the imported key

## Key Features

### Automatic Key Specification Verification

The implementation automatically verifies that imported keys have the correct specifications:

- **KeySpec**: `ECC_SECG_P256K1` (required for Ethereum)
- **KeyUsage**: `SIGN_VERIFY` (required for signing operations)
- **Origin**: `EXTERNAL` (imported keys)

### Enhanced Error Handling

- Validates private key format before import
- Cleans up failed imports automatically
- Provides detailed error messages for troubleshooting

### Fallback Support

If no `PRIVATE_KEY` is found in the environment, the system falls back to creating a new KMS key (original behavior).

## Security Considerations

1. **Private Key Storage**: Store your private key securely in the `.env` file
2. **KMS Permissions**: The imported key inherits AWS KMS security controls
3. **Import Process**: Private key is encrypted during import using RSA-OAEP
4. **Key Material**: AWS KMS protects the imported key material with hardware security modules

## File Structure

```
aws-kms-ethereum-accounts/
├── .env                                    # Your private key (create this)
├── .env.example                           # Example environment file (if created)
├── aws_kms_lambda_ethereum/
│   ├── kms_key_import.py                  # New: KMS import functionality
│   ├── aws_kms_lambda_ethereum_stack.py   # Modified: Import support
│   └── _lambda/functions/
│       ├── eth_client/
│       │   ├── lambda_helper.py           # Modified: Key verification
│       │   └── requirements.txt           # Modified: New dependencies
│       └── eth_client_eip1559/
│           ├── lambda_helper.py           # Modified: Key verification
│           └── requirements.txt           # Modified: New dependencies
├── test_kms_import.py                     # New: Test script
├── requirements.txt                       # Modified: New dependencies
└── KMS_IMPORT_GUIDE.md                    # This guide
```

## API Usage

The Lambda functions continue to work with the same API:

### Get Ethereum Address

```json
{
  "operation": "status"
}
```

### Sign Transaction

```json
{
  "operation": "sign",
  "dst_address": "0x...",
  "amount": 0.1,
  "nonce": 0
}
```

## Troubleshooting

### Common Issues

1. **Invalid Private Key Format**

   - Ensure 64-character hex string without `0x` prefix
   - Check for extra spaces or newlines in `.env` file

2. **AWS Permissions**

   - Ensure your AWS credentials have KMS permissions
   - Required permissions: `kms:CreateKey`, `kms:GetParametersForImport`, `kms:ImportKeyMaterial`

3. **Import Failures**
   - Failed keys are automatically scheduled for deletion (7-day window)
   - Check CloudWatch logs for detailed error messages

### Verification Commands

```bash
# Test key import
python test_kms_import.py

# Check AWS KMS keys
aws kms list-keys --query 'Keys[?KeyUsage==`SIGN_VERIFY`]'

# Describe specific key
aws kms describe-key --key-id <your-key-id>
```

## Migration from Existing Keys

If you're migrating from an existing deployment:

1. Export your current key material (if possible)
2. Update your `.env` file with the private key
3. Redeploy with `cdk deploy`
4. Update any stored key IDs in your applications

## Support

For issues or questions:

1. Check the test script output for specific errors
2. Review AWS CloudWatch logs for Lambda execution details
3. Verify KMS key specifications using AWS CLI
