# Disclaimer
>
> This README file was generated entirely by AI.

# Blockchain Simulation in C

This project implements a simplified blockchain ledger simulation in C, demonstrating core concepts such as transactions, blocks, Merkle trees, Proof of Work (mining), and digital signatures using RSA and SHA-256.

## File Content: [blockchain.c](blockchain.c)

The [blockchain.c](blockchain.c) file contains a complete implementation of a multi-user blockchain environment. It uses the OpenSSL library for cryptographic operations and POSIX threads (`pthread`) to simulate concurrent user activities.

### Key Components

- **Data Structures**:
  - `Transaction`: Stores sender/receiver identifiers, data, digital signatures, and hashes.
  - `Block`: Contains a list of transactions, a timestamp, the previous block's hash, a nonce for mining, and a Merkle root.
  - `Ledger`: Manages the chain of blocks (Genesis to Latest).
  - `User`: Represents a participant with an RSA key pair and a local copy of the ledger.

- **Cryptographic Functions**:
  - RSA key pair generation and public key extraction.
  - SHA-256 hashing for transactions and blocks.
  - Digital signing of transactions using private keys and verification using public keys.

- **Blockchain Logic**:
  - **Merkle Tree**: Calculates the Merkle root of transactions within a block to ensure data integrity.
  - **Proof of Work**: A mining function that finds a nonce satisfying a specific difficulty level (leading zeros in the hash).
  - **Integrity Verification**: Functions to verify transaction signatures, Merkle roots, and the overall chain consistency.

- **Simulation Scenarios**:
  - **Scenario 1**: Creation and mining of the Genesis block.
  - **Scenario 2**: Standard transaction creation, verification, and block mining.
  - **Scenario 3**: Attempted transaction forgery (security test).
  - **Scenario 4**: Attempted block tampering (integrity test).
  - **Scenario 5**: Attempted modification of an existing block's transaction.

## How It Works

1. **Initialization**: The program initializes OpenSSL and creates multiple users, each with their own RSA key pair and local ledger.
2. **Genesis Block**: A "Genesis" transaction is created, wrapped in the first block, mined, and added to the global and local ledgers.
3. **Transactions**: Users create transactions by signing the data with their private keys. Other users verify these signatures using the sender's public key.
4. **Mining**: Valid transactions are bundled into a block. The miner performs "Proof of Work" by incrementing a nonce until the block's hash meets the network's difficulty requirement.
5. **Consensus & Security**: The simulation demonstrates how tampered data or forged signatures are detected and rejected by the verification logic, maintaining the ledger's immutability.

## Compilation and Execution

To run this simulation, you need the OpenSSL development libraries installed.

```bash
gcc -o blockchain blockchain.c -pthread -lssl -lcrypto
./blockchain
```

*Note: On macOS with Homebrew, you may need to specify the include and library paths for OpenSSL.*
