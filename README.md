# Hippius (Legacy 0.2.x IPFS Python SDK — Archived)

> **Important (`hippius` >= `0.29.0` on PyPI):** The `hippius` package on PyPI now installs the **`hippius`** command, the unified Hippius CLI for Object Storage (S3), Confidential VMs & Sealed Self-Custody, Confidential Sandboxes, Managed Kubernetes/PostgreSQL, App Engine, CDN/WAF, Authoritative DNS, Hub, and Billing. Its wheels exist only for macOS (x86_64, arm64) and Linux (x86_64, aarch64); on Windows, `pip install hippius` quietly installs the old IPFS SDK 0.2.77 instead:
>
> ```bash
> pip install --upgrade hippius
> # or isolated:
> uv tool install hippius
> pipx install hippius
> ```
>
> Source & documentation for the `hippius` command: **https://github.com/thenervelab/hippius-cli** · **https://docs.hippius.com**
>
> *(Note: Users requiring the retired 0.2.x IPFS Python SDK can pin `pip install "hippius==0.2.77"`.)*

A legacy Python SDK and CLI for interacting with retired Hippius IPFS storage.

## Features

- IPFS operations: Upload and download files to/from IPFS
- Multiple connection methods for IPFS (RPC or HTTP API)
- Human-readable formatting of file sizes and CIDs
- Simple and intuitive API for ML developers
- Substrate blockchain integration for decentralized storage references
- End-to-end encryption for secure file storage and retrieval
- Built-in CLI tools for encryption key generation
- Asynchronous API for efficient I/O operations

## Installation

These commands install this retired IPFS-era SDK, pinned to its last release, 0.2.77. An unpinned `hippius` from PyPI is now the `hippius` CLI (see above).

```bash
# Using pip
pip install "hippius==0.2.77"

# Using Poetry
poetry add "hippius==0.2.77"

# With clipboard support for encryption key utility
poetry add "hippius==0.2.77" -E clipboard
```

## ⚠️ IMPORTANT: IPFS Node Configuration Required

**The public IPFS node (`https://store.hippius.network`) has been deprecated and is no longer available as a default.**

You must configure your own IPFS node using one of these methods:

### Option 1: Environment Variable
```bash
export IPFS_NODE_URL=http://your-ipfs-node:5001
```

### Option 2: Config File
```bash
hippius config set ipfs.api_url http://your-ipfs-node:5001
```

### Option 3: Local IPFS Node
```bash
hippius config set ipfs.local_ipfs true
# Requires IPFS daemon running on localhost:5001
```

### Alternative: Use S3 Endpoint
If managing an IPFS node is not suitable for your use case, we recommend using our S3-compatible endpoint instead:
- [S3 Integration Documentation](https://docs.hippius.com/storage/s3/integration)

---

## Quick Start

```python
import asyncio
from hippius_sdk import HippiusClient

# Initialize with your own IPFS node
client = HippiusClient(
    ipfs_gateway="https://your-gateway.example.com",
    ipfs_api_url="http://your-ipfs-node:5001",
)

# Or use local IPFS node
client = HippiusClient(
    ipfs_api_url="http://localhost:5001"
)

async def main():
    # Upload a file to IPFS
    result = await client.upload_file("path/to/your/model.pt")
    print(f"File uploaded with CID: {result['cid']}")
    print(f"File size: {result['size_formatted']}")
    
    # Download a file from IPFS
    dl_result = await client.download_file(result['cid'], "path/to/save/model.pt")
    print(f"Download successful in {dl_result['elapsed_seconds']} seconds")
    print(f"File size: {dl_result['size_formatted']}")
    
    # Check if a file exists
    exists_result = await client.exists(result['cid'])
    print(f"File exists: {exists_result['exists']}")
    print(f"Gateway URL: {exists_result['gateway_url']}")
    
    # Get file content directly
    content_result = await client.cat(result['cid'])
    if content_result['is_text']:
        print(f"Content preview: {content_result['text_preview']}")
    else:
        print(f"Binary content (hex): {content_result['hex_preview']}")
    print(f"Content size: {content_result['size_formatted']}")
    
    # Pin a file to ensure it stays on the network
    pin_result = await client.pin(result['cid'])
    print(f"Pinning successful: {pin_result['success']}")
    print(f"Message: {pin_result['message']}")
    
    # Format a CID for display (non-async utility function)
    formatted_cid = client.format_cid(result['cid'])
    print(f"Formatted CID: {formatted_cid}")
    
    # Format file size for display (non-async utility function)
    formatted_size = client.format_size(1024 * 1024)
    print(f"Formatted size: {formatted_size}")  # Output: 1.00 MB

# Run the async function
if __name__ == "__main__":
    asyncio.run(main())
```

## Encryption Support

Hippius SDK supports end-to-end encryption for secure file storage and retrieval using the NaCl (libsodium) cryptography library.

### Generating an Encryption Key

```bash
# After installing the SDK, you can use the built-in command-line tool:
hippius-keygen

# Generate and copy to clipboard (requires pyperclip)
hippius-keygen --copy
```

### Setting Up Encryption

The SDK can be configured to use encryption in several ways:

1. Through environment variables (recommended for development):
   ```
   # In your .env file
   HIPPIUS_ENCRYPTION_KEY=your-base64-encoded-key
   HIPPIUS_ENCRYPT_BY_DEFAULT=true
   ```

2. Directly in code:
   ```python
   import base64
   import asyncio
   from hippius_sdk import HippiusClient
   
   # Decode the base64 key
   encryption_key = base64.b64decode("your-base64-encoded-key")
   
   # Initialize client with encryption enabled
   client = HippiusClient(
       encrypt_by_default=True,
       encryption_key=encryption_key
   )
   
   async def main():
       # Generate a new key programmatically (non-async utility method)
       encoded_key = client.generate_encryption_key()
       print(f"Generated key: {encoded_key}")
   
   # Run the async function
   asyncio.run(main())
   ```

### Using Encryption

Once configured, encryption works transparently:

```python
import asyncio
from hippius_sdk import HippiusClient

client = HippiusClient()

async def main():
    # Upload with encryption (uses default setting)
    result = await client.upload_file("sensitive_data.txt")
    
    # Explicitly enable/disable encryption for a specific operation
    encrypted_result = await client.upload_file("sensitive_data.txt", encrypt=True)
    unencrypted_result = await client.upload_file("public_data.txt", encrypt=False)
    
    # Download and decrypt automatically
    dl_result = await client.download_file(encrypted_result['cid'], "decrypted_file.txt")
    
    # Explicitly control decryption
    decrypted_result = await client.download_file(encrypted_result['cid'], "output.txt", decrypt=True)
    raw_result = await client.download_file(encrypted_result['cid'], "still_encrypted.txt", decrypt=False)
    
    # View encrypted content
    content = await client.cat(encrypted_result['cid'], decrypt=True)

# Run the async function
asyncio.run(main())
```

## Erasure Coding

Hippius SDK supports Reed-Solomon erasure coding for reliable and resilient file storage. This allows files to be split into chunks with added redundancy, so that the original file can be reconstructed even if some chunks are lost.

### Erasure Coding Concepts

- **k**: The number of data chunks needed to reconstruct the original file
- **m**: The total number of chunks created (m > k)
- The file can be reconstructed from any k chunks out of m total chunks
- Higher redundancy (m-k) provides better protection against chunk loss

### Using Erasure Coding

```python
import asyncio
from hippius_sdk import HippiusClient

client = HippiusClient()

async def main():
    # Erasure code a file with default parameters (k=3, m=5)
    result = await client.erasure_code_file("large_file.mp4")
    metadata_cid = result["metadata_cid"]
    
    # Use custom parameters for more redundancy
    result = await client.erasure_code_file(
        file_path="important_data.zip",
        k=4,               # Need 4 chunks to reconstruct
        m=10,              # Create 10 chunks total (6 redundant)
        chunk_size=2097152,  # 2MB chunks
        encrypt=True       # Encrypt before splitting
    )
    
    # Store erasure-coded file in Hippius marketplace
    result = await client.store_erasure_coded_file(
        file_path="critical_backup.tar",
        k=3,
        m=5,
        encrypt=True,
        miner_ids=["miner1", "miner2", "miner3"]
    )
    
    # Reconstruct a file from its metadata
    reconstructed_path = await client.reconstruct_from_erasure_code(
        metadata_cid=metadata_cid,
        output_file="reconstructed_file.mp4"
    )

# Run the async function
asyncio.run(main())
```

### When to Use Erasure Coding

Erasure coding is particularly useful for:

- Large files where reliability is critical
- Long-term archival storage
- Data that must survive partial network failures
- Situations where higher redundancy is needed without full replication

### Advanced Features

#### Small File Handling

The SDK automatically adjusts parameters for small files:

- If a file is too small to be split into `k` chunks, the SDK will adjust the chunk size
- For very small files, the content is split into exactly `k` sub-blocks
- Parameters are always optimized to provide the requested level of redundancy

#### Robust Storage in Marketplace

When using `store_erasure_coded_file`, the SDK now:

- Stores both the metadata file AND all encoded chunks in the marketplace
- Ensures miners can access all necessary data for redundancy and retrieval
- Reports total number of files stored for verification

#### CLI Commands

The CLI provides powerful commands for erasure coding:

```bash
# Basic usage with automatic parameter adjustment
hippius erasure-code myfile.txt

# Specify custom parameters
hippius erasure-code large_video.mp4 --k 4 --m 8 --chunk-size 4194304

# For smaller files, using smaller parameters
hippius erasure-code small_doc.txt --k 2 --m 5 --chunk-size 4096

# Reconstruct a file from its metadata CID
hippius reconstruct QmMetadataCID reconstructed_file.mp4
```

The CLI provides detailed output during the process, including:
- Automatic parameter adjustments for optimal encoding
- Progress of chunk creation and upload
- Storage confirmation in the marketplace
- Instructions for reconstruction

#### Erasure Coding

Erasure coding offers redundancy by splitting files into chunks:

```bash
# Basic erasure coding with default parameters (k=3, m=5)
hippius erasure-code my_large_file.zip

# Erasure code with custom parameters for increased redundancy
hippius erasure-code my_important_file.mp4 --k 4 --m 10 --chunk-size 2097152 --encrypt
```

To reconstruct a file from erasure-coded chunks:

```bash
hippius reconstruct QmMetadataCID reconstructed_filename
```

#### Listing Erasure Coded Files

To view only your erasure-coded files:

```bash
# List all erasure-coded files
hippius ec-files

# Show all miners for each erasure-coded file
hippius ec-files --all-miners

# Show associated chunks for each erasure-coded file
hippius ec-files --show-chunks
```

This command provides detailed information about each erasure-coded file including:
- Original file name
- Metadata CID
- File size
- Number of chunks
- Miners storing the file
- Reconstruction command

The `ec-files` command is optimized for performance through parallel processing and intelligent filtering, making it efficient even with large numbers of files.

#### Performance Considerations

The erasure coding implementation has been optimized for:

1. **Speed**: Parallel processing for file operations
2. **Memory efficiency**: Files are processed in chunks to minimize memory usage
3. **Auto-tuning**: Parameters like chunk size are automatically adjusted for small files
4. **Intelligent filtering**: The system can quickly identify potential erasure-coded files

For extremely large files (>1GB), consider using larger chunk sizes to improve performance:

```bash
hippius erasure-code large_video.mp4 --chunk-size 10485760  # 10MB chunks
```

#### Directory Support for Erasure Coding

Hippius SDK now supports applying erasure coding to entire directories:

```bash
# Apply erasure coding to an entire directory
hippius erasure-code my_directory/

# The CLI will detect that it's a directory and offer two options:
# 1. Archive the directory first, then erasure code the archive
# 2. Apply erasure coding to each file in the directory individually
```

When choosing the second option, the system will process each file in the directory individually, adjusting parameters like chunk size automatically for small files. A summary of the operation will be displayed, showing:
- Total files processed
- Successfully coded files with their metadata CIDs
- Any files that failed, with error details

To reconstruct a file from erasure-coded chunks:

```bash
hippius reconstruct QmMetadataCID reconstructed_filename
```

#### Default Address Management

Hippius SDK now allows setting a default address for read-only operations, making it easier to use commands like `files` and `ec-files` without specifying an account address each time:

```bash
# Set a default address for read-only operations
hippius address set-default 5H1QBRF7T7dgKwzVGCgS4wioudvMRf9K4NEDzfuKLnuyBNzH

# View the currently set default address
hippius address get-default

# Clear the default address
hippius address clear-default
```

Once a default address is set, commands like `hippius files` and `hippius ec-files` will automatically use this address when no explicit address is provided.

#### Troubleshooting

1. **IPFS Connection Issues**: Make sure you have either:
   - A local IPFS daemon running (`ipfs daemon` in a separate terminal)
   - Or proper environment variables set in `.env` for remote connections

2. **Missing Dependencies**: If you get import errors, ensure all dependencies are installed:
   ```bash
   poetry install --all-extras
   ```

3. **CLI Not Found**: If the `hippius` command isn't found after installing, try:
   ```bash
   # Verify it's installed
   poetry show hippius
   
   # Check your PATH
   which hippius
   ```

4. **Default Address Issues**: If you receive errors about missing account address:
   ```bash
   # Set a default address for read-only operations
   hippius address set-default 5H1QBRF7T7dgKwzVGCgS4wioudvMRf9K4NEDzfuKLnuyBNzH
   ```

5. **Substrate Issues**: For marketplace operations, make sure your `.env` has the correct `SUBSTRATE_SEED_PHRASE` and `SUBSTRATE_URL` values.

6. **Erasure Coding Problems**:
   - **"Wrong length for input blocks"**: This typically happens with very small files
     ```bash
     # Try smaller k and m values for small files
     hippius erasure-code small_file.txt --k 2 --m 3
     ```
   - **Directories can't be directly coded**: Use the directory support option when prompted
   - **"zfec is required"**: Install the missing package
     ```bash
     pip install zfec
     poetry add zfec
     ```
   - **Slow performance with large files**: Increase chunk size
     ```bash
     hippius erasure-code large_file.mp4 --chunk-size 5242880  # 5MB chunks
     ```

## Command Line Interface

The Hippius SDK includes a powerful command-line interface (CLI) that provides access to all major features of the SDK directly from your terminal.

### Basic Usage

```bash
# Get help and list available commands
hippius --help

# Set global options (requires configured IPFS node)
hippius --gateway https://get.hippius.network --api-url http://your-ipfs-node:5001 --verbose
```

### IPFS Operations

```bash
# Download a file from IPFS
hippius download QmCID123 output_file.txt

# Check if a CID exists
hippius exists QmCID123

# Display file content
hippius cat QmCID123

# Store a file on IPFS and Hippius Marketplace
hippius store my_file.txt

# Store a directory on IPFS and Hippius Marketplace
hippius store-dir ./my_directory
```

### Account Operations

```bash
# Check available credits for an account
hippius credits

# Check credits for a specific account
hippius credits 5H1QBRF7T7dgKwzVGCgS4wioudvMRf9K4NEDzfuKLnuyBNzH

# View files stored by an account
hippius files

# View files for a specific account
hippius files 5H1QBRF7T7dgKwzVGCgS4wioudvMRf9K4NEDzfuKLnuyBNzH

# Show all miners for each file
hippius files --all-miners

# View only erasure-coded files
hippius ec-files

# View erasure-coded files with details about chunks
hippius ec-files --show-chunks
```

### Encryption

```bash
# Generate an encryption key
hippius keygen

# Generate and copy to clipboard
hippius keygen --copy

# Upload with encryption
hippius store my_file.txt --encrypt

# Download and decrypt
hippius download QmCID123 output_file.txt --decrypt
```

### Erasure Coding

```bash
# Erasure code a file with default parameters (k=3, m=5)
hippius erasure-code large_file.mp4

# Erasure code with custom parameters
hippius erasure-code important_data.zip --k 4 --m 10 --chunk-size 2097152 --encrypt

# Reconstruct a file from its metadata
hippius reconstruct QmMetadataCID reconstructed_file.mp4

# List all your erasure-coded files with metadata CIDs
hippius ec-files

# Show all miners for each erasure-coded file
hippius ec-files --all-miners

# Show detailed information including associated chunks
hippius ec-files --show-chunks
```

The `ec-files` command has been optimized for performance and can now handle large numbers of files efficiently through parallel processing.

### Using Environment Variables

The CLI automatically reads from your `.env` file for common settings:

```
HIPPIUS_KEY=your_hippius_key_here
IPFS_GATEWAY=https://get.hippius.network
IPFS_NODE_URL=http://localhost:5001  # Your IPFS node URL (required)
HIPPIUS_ENCRYPTION_KEY=your-base64-encoded-key
HIPPIUS_ENCRYPT_BY_DEFAULT=true|false
```

## Detailed Usage

### IPFS Operations

```python
import asyncio
from hippius_sdk import IPFSClient

async def main():
    # Initialize the IPFS client with your own IPFS node
    ipfs_client = IPFSClient(
        gateway="https://get.hippius.network",  # For downloads
        api_url="http://your-ipfs-node:5001"     # For uploads (required)
    )

    # Or use local IPFS node
    ipfs_client = IPFSClient(
        api_url="http://localhost:5001"
    )
    
    # Upload a file
    result = await ipfs_client.upload_file("path/to/your/file.txt")
    cid = result["cid"]
    size = result["size_formatted"]
    
    # Upload a directory
    dir_result = await ipfs_client.upload_directory("path/to/your/directory")
    dir_cid = dir_result["cid"]
    file_count = dir_result["file_count"]
    total_size = dir_result["size_formatted"]
    
    # Download a file
    dl_result = await ipfs_client.download_file(cid, "path/to/save/file.txt")
    success = dl_result["success"]
    elapsed_time = dl_result["elapsed_seconds"]
    
    # Check if a CID exists
    exists_result = await ipfs_client.exists(cid)
    exists = exists_result["exists"]
    gateway_url = exists_result["gateway_url"]
    
    # Get file content directly
    content_result = await ipfs_client.cat(cid)
    content = content_result["content"]
    is_text = content_result["is_text"]
    preview = content_result["text_preview"] if is_text else content_result["hex_preview"]
    
    # Pin a file
    pin_result = await ipfs_client.pin(cid)
    success = pin_result["success"]
    message = pin_result["message"]
    
    # Format a CID (non-async utility function)
    formatted_cid = ipfs_client.format_cid("6261666b7265696134...")  # Hex-encoded CID
    # Will return a proper formatted CID like "bafkrei..."
    
    # Format a file size (non-async utility function)
    human_readable = ipfs_client.format_size(1048576)  # 1 MB

# Run the async function
asyncio.run(main())
```

### IPFS Connection Methods

The SDK provides robust connection handling for IPFS:

1. **RPC Connection (Default)**: Attempts to connect to the IPFS node via its RPC port (typically 5001) using the `ipfshttpclient` library.

2. **HTTP API Fallback**: If the RPC connection fails, the SDK automatically falls back to using the HTTP REST API (same approach as used in web browsers).

This dual approach ensures maximum compatibility across different environments. The fallback happens automatically, so you don't need to worry about it.

## Configuration

Hippius SDK now supports persistent configuration stored in your home directory at `~/.hippius/config.json`. This makes it easier to manage your settings without having to specify them each time or maintain environment variables.

### Configuration Management

The configuration file is automatically created with default values when you first use the SDK. You can manage it using the CLI:

```bash
# List all configuration settings
hippius config list

# Get a specific configuration value
hippius config get ipfs gateway

# Set a configuration value
hippius config set ipfs gateway https://get.hippius.network

# Import settings from your .env file
hippius config import-env

# Reset configuration to default values
hippius config reset
```

### Configuration Structure

The configuration is organized in the following sections:

```json
{
  "ipfs": {
    "gateway": "https://get.hippius.network",
    "api_url": "http://your-ipfs-node:5001",
    "local_ipfs": false
  },
  "substrate": {
    "accounts": {},
    "active_account": null
  },
  "encryption": {
    "encrypt_by_default": false,
    "encryption_key": null
  },
  "erasure_coding": {
    "default_k": 3,
    "default_m": 5,
    "default_chunk_size": 1048576
  },
  "cli": {
    "verbose": false,
    "max_retries": 3
  }
}
```

### Environment Variables and Configuration

The SDK still supports environment variables for backward compatibility. You can import settings from your `.env` file to the configuration using:

```bash
hippius config import-env
```

### Using Configuration in Code

```python
import asyncio
from hippius_sdk import get_config_value, set_config_value, HippiusClient

# Get a configuration value
gateway = get_config_value("ipfs", "gateway")
print(f"Current gateway: {gateway}")

# Set a configuration value
set_config_value("ipfs", "gateway", "https://dweb.link")

# Client will automatically use configuration values
client = HippiusClient()

async def main():
    # Your async code here
    pass

# Run the async function
asyncio.run(main())
```

## Development

```bash
# Clone the repository
git clone https://github.com/your-username/hippius-sdk.git
cd hippius-sdk

# Install dependencies
poetry install

# With encryption and clipboard support
poetry install -E clipboard

# Run tests
poetry run pytest
```

## Testing Locally

You can test Hippius locally during development or before publishing to PyPI. Here's how to test both the SDK and CLI components:

### 1. Install in Development Mode

The easiest way to test everything together is to install the package in development mode:

```bash
# In the root directory of the project
poetry install

# With encryption and clipboard support
poetry install -E clipboard
```

This makes both the SDK and CLI available while still allowing you to make changes to the code.

### 2. Testing the CLI

After installing in development mode, you can run the CLI commands directly:

```bash
# Basic commands
hippius --help
hippius download QmCID123 output_file.txt
hippius keygen

# To see what commands would do without actually running them, add --verbose
hippius --verbose store myfile.txt
```

If you want to test CLI changes without reinstalling the package:

```bash
# Run the CLI module directly
python -m hippius_sdk.cli download QmCID123 output_file.txt

# Or make it executable and run it directly
chmod +x hippius_sdk/cli.py
./hippius_sdk/cli.py download QmCID123 output_file.txt
```

### 3. Testing the SDK

To test the SDK components, you can create a small test script:

```python
# test_script.py
import asyncio
from hippius_sdk import HippiusClient
from dotenv import load_dotenv
import os

# Load environment variables
load_dotenv()

# Create a client
client = HippiusClient()

async def test_ipfs_client():
    # Test a simple operation
    print("Testing IPFS client...")
    try:
        result = await client.exists("QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx")
        print(f"Result: {result}")
    except Exception as e:
        print(f"Error: {e}")

# Run the async function
asyncio.run(test_ipfs_client())
```

Then run it:

```bash
python test_script.py
```

### 4. Running Unit Tests

You can use pytest to run the test suite:

```bash
# Run all tests
poetry run pytest

# Run specific tests
poetry run pytest tests/test_ipfs.py

# Run a specific test function
poetry run pytest tests/test_ipfs.py::test_upload_file
```

### 5. Building and Testing the Package

If you want to test the exact package that will be uploaded to PyPI:

```bash
# Build the package
poetry build

# Install the built package in a virtual environment
python -m venv test_env
source test_env/bin/activate  # On Windows: test_env\Scripts\activate
pip install dist/hippius-0.1.0-py3-none-any.whl

# Test the installed package
hippius --help
```

### Troubleshooting Local Testing

1. **IPFS Connection Issues**: Make sure you have either:
   - A local IPFS daemon running (`ipfs daemon` in a separate terminal)
   - Or proper environment variables set in `.env` for remote connections

2. **Missing Dependencies**: If you get import errors, ensure all dependencies are installed:
   ```bash
   poetry install --all-extras
   ```

3. **CLI Not Found**: If the `hippius` command isn't found after installing, try:
   ```bash
   # Verify it's installed
   poetry show hippius
   
   # Check your PATH
   which hippius
   ```

4. **Default Address Issues**: If you receive errors about missing account address:
   ```bash
   # Set a default address for read-only operations
   hippius address set-default 5H1QBRF7T7dgKwzVGCgS4wioudvMRf9K4NEDzfuKLnuyBNzH
   ```

5. **Substrate Issues**: For marketplace operations, make sure your `.env` has the correct `SUBSTRATE_SEED_PHRASE` and `SUBSTRATE_URL` values.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This project is licensed under the MIT License - see the LICENSE file for details.

### Account Management with HIPPIUS_KEY

The Hippius SDK uses HIPPIUS_KEY for authentication. For enhanced security, you can encrypt your HIPPIUS_KEY with a password:

```bash
# Login with your HIPPIUS_KEY
hippius account login
# You will be prompted for:
# - Account name
# - HIPPIUS_KEY (from https://hippius.com/account/api-keys)
# - Optional encryption password

# Check account status
hippius account info

# Encrypt an existing HIPPIUS_KEY
hippius account encode --name myaccount
# You will be prompted to enter and confirm a password

# List all accounts
hippius account list

# Switch between accounts
hippius account switch myaccount

# Export account (for backup)
hippius account export --name myaccount --file backup.json

# Import account
hippius account import --file backup.json
```

> **Note:** Password-based encryption requires both the `pynacl` and `cryptography` Python packages, which are included as dependencies when you install Hippius SDK.

To use password-based HIPPIUS_KEY encryption:
1. During login, choose to encrypt your HIPPIUS_KEY when prompted
2. Enter and confirm a secure password
3. The HIPPIUS_KEY will be encrypted using your password and stored safely
4. When the SDK needs to use your HIPPIUS_KEY, you'll be prompted for your password
5. Your password is never stored - it's only used temporarily to decrypt the HIPPIUS_KEY

This provides enhanced security by:
- Protecting your HIPPIUS_KEY with a password only you know
- Never storing the HIPPIUS_KEY in plain text
- Using strong cryptography (PBKDF2 with SHA-256) to derive encryption keys
- Requiring your password every time operations are performed

> **Migration from v0.2.x:** If you're upgrading from an older version that used seed phrases, please see [MIGRATION_GUIDE.md](./MIGRATION_GUIDE.md)

When interacting with the Hippius SDK programmatically, you can provide your HIPPIUS_KEY:

```python
import asyncio
from hippius_sdk import HippiusClient

# Use HIPPIUS_KEY from environment
client = HippiusClient()

# Or provide HIPPIUS_KEY explicitly
client = HippiusClient(hippius_key="your_hippius_key")

# If your key is encrypted, provide the password
client = HippiusClient(
    hippius_key="your_encrypted_key",
    hippius_key_password="your-password"
)

async def main():
    # Upload a file
    result = await client.upload_file("myfile.txt")
    print(f"Uploaded: {result['cid']}")

# Run the async function
asyncio.run(main())
```

### Multi-Account Management

Hippius SDK supports managing multiple named accounts, each with their own HIPPIUS_KEY:

```bash
# Login with first account
hippius account login
# Enter name: my-production
# Enter HIPPIUS_KEY: ...
# Encrypt? Yes

# Login with second account
hippius account login
# Enter name: my-development
# Enter HIPPIUS_KEY: ...
# Encrypt? No

# List all configured accounts
hippius account list

# Switch the active account
hippius account switch my-development

# Check the status of a specific account
hippius account info --name my-production

# Delete an account
hippius account delete my-development
```

Key features of the multi-account system:

1. **Named Accounts**: Each account has a unique name for easy identification
2. **Independent HIPPIUS_KEYs**: Each account can use a different HIPPIUS_KEY
3. **Active Account**: One account is designated as "active" and used by default
4. **Optional Encryption**: Each account can choose whether to encrypt its HIPPIUS_KEY
5. **Easy Switching**: Quickly switch between accounts for different projects

To use multiple accounts in your code:

```python
import asyncio
from hippius_sdk import HippiusClient, set_active_account, list_accounts

async def main():
    # List all accounts
    accounts = list_accounts()
    for name, data in accounts.items():
        print(f"{name}: {data.get('ss58_address')}")
    
    # Switch the active account
    set_active_account("my-production")

    # Create a client with the active account (if encrypted)
    client = HippiusClient(hippius_key_password="your-password")

    # Or specify a different account to use
    client = HippiusClient(
        account_name="my-development",
        hippius_key_password="your-password"
    )

# Run the async function
asyncio.run(main())
```

The multi-account system makes it easier to manage multiple identities while maintaining security and convenience.