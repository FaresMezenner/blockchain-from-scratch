/*****
 *
 * This program simulates a simple blockchain ledger with multiple users.
 * Made by: Mezenner Fares
 *
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <openssl/sha.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#define MAX_HASH_SIZE (SHA256_DIGEST_LENGTH * 2 + 1)
#define MAX_DATA_SIZE 256
#define KEY_SIZE 32
#define SIGNATURE_SIZE 256
#define DIFFICULTY 1

// Transaction structure
typedef struct
{
    char from[KEY_SIZE + 1];                // Sender's public key
    char to[KEY_SIZE + 1];                  // Receiver's public key
    char data[MAX_DATA_SIZE];               // Transaction data
    char signature[SIGNATURE_SIZE * 2 + 1]; // Digital signature: encrypted data with sender's private key, other's verify it with the sender's public key (calculated after hashing the data)
    char hash[MAX_HASH_SIZE];               // Hash of the transaction, calculated when it is created based on its data and acts like an ID to ensure integrity

    unsigned char *sender_pubkey; // Serialized sender's public key
    int sender_pubkey_len;        // Length of sender's public key
} Transaction;

typedef struct
{
    int num_transaction;
    Transaction *transactions;
    time_t timestamp;                  // When block was created
    char previous_hash[MAX_HASH_SIZE]; // Hash of the previous block
    int nonce;                         // Nonce for proof of work
    int difficulty;                    // Difficulty level for mining
    char merkle_root[MAX_HASH_SIZE];   // Merkle root of the transactions

    struct Block *next; // Pointer to the next block in the chain
    struct Block *prev; // Pointer to the previous block in the chain

} Block;

typedef struct
{
    Block *genesis_block; // Pointer to the genesis block
    Block *latest_block;  // Pointer to the latest block
    int block_count;      // Total number of blocks in the chain
} Ledger;

typedef struct
{
    unsigned char *sender_pubkey;  // Serialized sender's public key
    int sender_pubkey_len;         // Length of sender's public key
    char identifier[KEY_SIZE + 1]; // Unique identifier for the user
} PublicUser;

typedef struct
{
    RSA *rsa;       // RSA key pair for signing and verifying transactions
    Ledger *ledger; // Pointer to the user's ledger
} User;

// User thread data structure
typedef struct
{
    int id;
    User user;
    PublicUser public_user;
} UserThreadData;

// Queue for storing transaction hashes for Merkle tree calculation
typedef struct QueueNode
{
    unsigned char hash[MAX_HASH_SIZE];
    struct QueueNode *next;
} QueueNode;

typedef struct
{
    QueueNode *front;
    QueueNode *rear;
} Queue;

// Global ledger to be shared among users
Ledger *global_ledger;
pthread_mutex_t ledger_mutex = PTHREAD_MUTEX_INITIALIZER;

void enqueue(Queue *q, char *hash)
{
    QueueNode *newNode = (QueueNode *)malloc(sizeof(QueueNode));
    if (!newNode)
        return;

    for (int i = 0; i < MAX_HASH_SIZE; i++)
    {
        newNode->hash[i] = hash[i];
    }
    newNode->hash[MAX_HASH_SIZE - 1] = '\0';
    newNode->next = NULL;

    if (q->rear == NULL)
    {
        q->front = q->rear = newNode;
    }
    else
    {
        q->rear->next = newNode;
        q->rear = newNode;
    }
}

int dequeue(Queue *q, char *hash)
{
    if (q->front == NULL)
        return 0;

    QueueNode *temp = q->front;
    for (int i = 0; i < MAX_HASH_SIZE; i++)
    {
        hash[i] = temp->hash[i];
    }

    q->front = temp->next;
    if (q->front == NULL)
        q->rear = NULL;

    free(temp);
    return 1;
}

void clear_queue(Queue *q)
{
    char temp[MAX_HASH_SIZE];
    while (dequeue(q, temp))
        ;
}

void print_block_transactions(Block *block)
{
    printf("Block Transactions:\n");
    for (int i = 0; i < block->num_transaction; i++)
    {
        printf("Transaction %d:\n", i + 1);
        printf("From: %s\n", block->transactions[i].from);
        printf("To: %s\n", block->transactions[i].to);
        printf("Data: %s\n", block->transactions[i].data);
        printf("Signature: %s\n", block->transactions[i].signature);
        printf("Hash: %s\n", block->transactions[i].hash);
    }
}

void print_block(Block *block)
{
    printf("Block Information:\n");
    printf("Timestamp: %ld\n", block->timestamp);
    printf("Nonce: %d\n", block->nonce);
    printf("Difficulty: %d\n", block->difficulty);
    printf("Previous Hash: %s\n", block->previous_hash);
    printf("Merkle Root: %s\n", block->merkle_root);
    print_block_transactions(block);
}

void hash_to_string(const unsigned char *binary_hash, char *hex_string)
{
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
    {
        sprintf(&hex_string[i * 2], "%02x", binary_hash[i]);
    }
    hex_string[MAX_HASH_SIZE - 1] = '\0';
}

int calculate_merkle_root(Transaction *transactions, int num_transactions, char *merkle_root)
{
    if (num_transactions <= 0 || transactions == NULL || merkle_root == NULL)
    {
        return 0;
    }

    Queue queue;
    queue.front = NULL;
    queue.rear = NULL;

    for (int i = 0; i < num_transactions; i++)
    {
        enqueue(&queue, transactions[i].hash);
    }

    if (num_transactions % 2 != 0)
    {
        enqueue(&queue, transactions[num_transactions - 1].hash);
    }

    char hash1[MAX_HASH_SIZE];
    char hash2[MAX_HASH_SIZE];

    while (queue.front != queue.rear)
    {
        if (!dequeue(&queue, hash1) || !dequeue(&queue, hash2))
        {
            clear_queue(&queue);
            return 0;
        }

        char concatenated_hash[MAX_HASH_SIZE * 2 - 1];
        snprintf(concatenated_hash, sizeof(concatenated_hash), "%s%s", hash1, hash2);

        unsigned char combined_hash[SHA256_DIGEST_LENGTH];
        SHA256((unsigned char *)concatenated_hash, strlen(concatenated_hash), combined_hash);

        char combined_hash_string[MAX_HASH_SIZE];
        hash_to_string(combined_hash, combined_hash_string);

        enqueue(&queue, combined_hash_string);
    }

    if (!dequeue(&queue, merkle_root))
    {
        return 0;
    }

    return 1;
}

void verify_merkle_root(Block *block)
{
    char calculated_merkle_root[MAX_HASH_SIZE];
    if (calculate_merkle_root(block->transactions, block->num_transaction, calculated_merkle_root))
    {
        if (strcmp(calculated_merkle_root, block->merkle_root) == 0)
        {
            printf("Merkle root verified successfully!\n");
        }
        else
        {
            printf("Merkle root verification failed!\n");
        }
    }
    else
    {
        printf("Failed to calculate Merkle root.\n");
    }
}

void calculate_transaction_hash(Transaction *transaction, char *hash)
{

    char concatenated_data[MAX_DATA_SIZE + KEY_SIZE * 2 + 1];
    snprintf(concatenated_data, sizeof(concatenated_data), "%s%s%s", transaction->from, transaction->to, transaction->data);

    unsigned char hash_result[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char *)transaction->data, strlen(transaction->data), hash_result);
    hash_to_string(hash_result, hash);
}

void verify_transaction_hash(Transaction *transaction)
{
    char calculated_hash[MAX_HASH_SIZE];
    calculate_transaction_hash(transaction, calculated_hash);

    if (strcmp(calculated_hash, transaction->hash) == 0)
    {
        printf("Transaction hash verified successfully!\n");
    }
    else
    {
        printf("Transaction hash verification failed!\n");
    }
}

int extract_public_key(RSA *rsa, unsigned char **pubkey, int *pubkey_len)
{
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio)
    {
        return 0;
    }

    if (!PEM_write_bio_RSAPublicKey(bio, rsa))
    {
        BIO_free(bio);
        return 0;
    }

    *pubkey_len = BIO_pending(bio);

    *pubkey = (unsigned char *)malloc(*pubkey_len);
    if (!*pubkey)
    {
        BIO_free(bio);
        return 0;
    }

    BIO_read(bio, *pubkey, *pubkey_len);
    BIO_free(bio);

    return 1;
}

RSA *create_rsa_from_pubkey(unsigned char *pubkey, int pubkey_len)
{
    BIO *bio = BIO_new_mem_buf(pubkey, pubkey_len);
    if (!bio)
    {
        return NULL;
    }

    RSA *rsa = PEM_read_bio_RSAPublicKey(bio, NULL, NULL, NULL);
    BIO_free(bio);

    return rsa;
}

void get_rsa_key_identifier(RSA *rsa, char *identifier, size_t max_size)
{
    const BIGNUM *n = NULL;
    RSA_get0_key(rsa, &n, NULL, NULL);

    unsigned char bin_data[256];
    int bin_len = BN_bn2bin(n, bin_data);

    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(bin_data, bin_len, hash);

    for (int i = 0; i < SHA256_DIGEST_LENGTH && i < max_size / 2; i++)
    {
        sprintf(&identifier[i * 2], "%02x", hash[i]);
    }
    identifier[max_size] = '\0';
}

char *get_identifier_from_pubkey(unsigned char *pubkey, int pubkey_len)
{
    char *identifier = (char *)malloc(KEY_SIZE + 1);
    if (!identifier)
    {
        return NULL;
    }
    identifier[KEY_SIZE] = '\0';

    BIO *bio = BIO_new_mem_buf(pubkey, pubkey_len);
    if (!bio)
    {
        return NULL;
    }

    RSA *rsa = PEM_read_bio_RSAPublicKey(bio, NULL, NULL, NULL);
    BIO_free(bio);

    if (!rsa)
    {
        return NULL;
    }

    get_rsa_key_identifier(rsa, identifier, KEY_SIZE);

    RSA_free(rsa);

    return identifier;
}

void generate_key_pair(RSA **rsa)
{
    *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);

    printf("Generating RSA key pair...\n");
    if (RSA_generate_key_ex(*rsa, 2048, e, NULL) != 1)
    {
        printf("Error generating RSA key pair\n");
        return;
    }
    printf("Key pair generated successfully!\n\n");
    BN_free(e);
}

void print_errors()
{
    unsigned long err;
    while ((err = ERR_get_error()))
    {
        char err_msg[256];
        ERR_error_string_n(err, err_msg, sizeof(err_msg));
        printf("Error: %s\n", err_msg);
    }
}

void sign_transaction(Transaction *transaction, RSA *private_key)
{
    char *transaction_hash = transaction->hash;

    unsigned char *signature = malloc(RSA_size(private_key));
    unsigned int signature_len = 0;
    if (RSA_sign(NID_sha256, (unsigned char *)transaction_hash, strlen(transaction_hash), signature, &signature_len, private_key) != 1)
    {
        print_errors();
        free(signature);
        return;
    }

    for (int i = 0; i < SIGNATURE_SIZE; i++)
    {
        sprintf(&transaction->signature[i * 2], "%02x", signature[i]);
    }
    transaction->signature[SIGNATURE_SIZE * 2] = '\0';

    free(signature);
    printf("Transaction signed successfully!\n");
}

int verify_transaction_signature(Transaction *transaction)
{
    unsigned char *binary_signature = malloc(SIGNATURE_SIZE);
    if (!binary_signature)
    {
        printf("Memory allocation failed\n");
        return 0;
    }

    for (int i = 0; i < SIGNATURE_SIZE; i++)
    {
        sscanf(&transaction->signature[i * 2], "%2hhx", &binary_signature[i]);
    }

    RSA *sender_rsa = create_rsa_from_pubkey(transaction->sender_pubkey,
                                             transaction->sender_pubkey_len);
    if (!sender_rsa)
    {
        printf("Failed to create RSA from public key\n");
        free(binary_signature);
        return 0;
    }

    int result = RSA_verify(NID_sha256, (unsigned char *)transaction->hash,
                            strlen(transaction->hash), binary_signature,
                            SIGNATURE_SIZE, sender_rsa);

    RSA_free(sender_rsa);
    free(binary_signature);

    if (result == 1)
    {
        printf("Transaction signature verified successfully!\n");
        return 1;
    }
    else
    {
        printf("Transaction signature verification failed!\n");
        print_errors();
        return 0;
    }
}

Transaction *create_transaction(char *to, char *data, RSA *rsa)
{
    Transaction *transaction = (Transaction *)malloc(sizeof(Transaction));
    if (!transaction)
    {
        printf("Memory allocation failed\n");
        return NULL;
    }

    char sender_key[KEY_SIZE + 1];
    get_rsa_key_identifier(rsa, sender_key, KEY_SIZE);

    transaction->sender_pubkey = NULL;
    transaction->sender_pubkey_len = 0;
    strcpy(transaction->from, sender_key);
    strcpy(transaction->to, to);
    strcpy(transaction->data, data);
    calculate_transaction_hash(&transaction, transaction->hash);

    extract_public_key(rsa, &transaction->sender_pubkey,
                       &transaction->sender_pubkey_len);

    sign_transaction(transaction, rsa);

    return transaction;
}

Block *create_block(int num_transactions, Transaction *transactions)
{
    Block *block = (Block *)malloc(sizeof(Block));
    if (!block)
    {
        printf("Memory allocation failed\n");
        return NULL;
    }

    block->num_transaction = num_transactions;
    block->transactions = transactions;
    block->timestamp = time(NULL);
    block->nonce = 0;
    block->difficulty = DIFFICULTY;

    block->next = NULL;
    block->prev = NULL;
    memset(block->previous_hash, 0, sizeof(block->previous_hash));
    memset(block->merkle_root, 0, sizeof(block->merkle_root));

    if (calculate_merkle_root(transactions, num_transactions, block->merkle_root))
    {
        printf("Merkle root calculated successfully!\n");
    }
    else
    {
        printf("Failed to calculate Merkle root.\n");
        free(block);
        return NULL;
    }

    return block;
}

void add_block_to_ledger(Ledger *ledger, Block *new_block)
{
    if (ledger->genesis_block == NULL)
    {
        ledger->genesis_block = new_block;
        ledger->latest_block = new_block;
    }
    else
    {
        new_block->prev = ledger->latest_block;
        ledger->latest_block->next = new_block;
        ledger->latest_block = new_block;
    }
    ledger->block_count++;
}

void verify_block_integrity_with_ledger(Ledger *ledger, Block *block)
{
    Block *current_block = ledger->latest_block;
    if (current_block == NULL)
    {
        printf("Ledger is empty. Cannot verify block integrity.\n");
        return;
    }
    char block_data[MAX_DATA_SIZE * 2 + MAX_HASH_SIZE];
    snprintf(block_data, sizeof(block_data), "%ld%d%s", current_block->timestamp, current_block->nonce, current_block->merkle_root);

    unsigned char hash_result[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char *)block_data, strlen(block_data), hash_result);
    char hash[MAX_HASH_SIZE];
    hash_to_string(hash_result, hash);
    if (strcmp(hash, block->previous_hash) == 0)
    {
        printf("Block integrity verified successfully!\n");
    }
    else
    {
        printf("Block integrity verification failed!\n");
    }
}

int mine_block(Block *block)
{
    char hash[MAX_HASH_SIZE];
    char target[DIFFICULTY + 1];
    memset(target, '0', block->difficulty);
    target[block->difficulty] = '\0';

    while (1)
    {
        char block_data[MAX_DATA_SIZE * 2 + MAX_HASH_SIZE];
        snprintf(block_data, sizeof(block_data), "%ld%d%s", block->timestamp, block->nonce, block->merkle_root);

        unsigned char hash_result[SHA256_DIGEST_LENGTH];
        SHA256((unsigned char *)block_data, strlen(block_data), hash_result);
        hash_to_string(hash_result, hash);

        if (strncmp(hash, target, block->difficulty) == 0)
        {
            printf("Block mined successfully with nonce: %d, and hash: %s\n", block->nonce, hash);
            break;
        }
        block->nonce++;
    }

    return 1;
}

int verify_mined_block(Block *block)
{
    char hash[MAX_HASH_SIZE];
    char target[DIFFICULTY + 1];
    memset(target, '0', block->difficulty);
    target[block->difficulty] = '\0';

    char block_data[MAX_DATA_SIZE * 2 + MAX_HASH_SIZE];
    snprintf(block_data, sizeof(block_data), "%ld%d%s", block->timestamp, block->nonce, block->merkle_root);

    unsigned char hash_result[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char *)block_data, strlen(block_data), hash_result);
    hash_to_string(hash_result, hash);

    if (strncmp(hash, target, block->difficulty) == 0)
    {
        printf("Block verified successfully with nonce: %d, and hash: %s\n", block->nonce, hash);
        return 1;
    }
    else
    {
        printf("Block verification failed!\n");
        return 0;
    }
}

void print_ledger(Ledger *ledger)
{
    printf("Ledger Information:\n");
    printf("Total Blocks: %d\n", ledger->block_count);
    printf("Genesis Block Hash: %s\n", ledger->genesis_block->merkle_root);
    printf("Latest Block Hash: %s\n", ledger->latest_block->merkle_root);
}

void copy_block(Block *dest, Block *src)
{
    dest->num_transaction = src->num_transaction;
    dest->transactions = malloc(sizeof(Transaction) * src->num_transaction);
    memcpy(dest->transactions, src->transactions, sizeof(Transaction) * src->num_transaction);
    dest->timestamp = src->timestamp;
    dest->nonce = src->nonce;
    dest->difficulty = src->difficulty;
    strcpy(dest->previous_hash, src->previous_hash);
    strcpy(dest->merkle_root, src->merkle_root);
    dest->next = NULL;
    dest->prev = NULL;
}

void update_block_previous_hash(Block *current_block, Block *prev_block)
{
    char block_data[MAX_DATA_SIZE * 2 + MAX_HASH_SIZE];
    snprintf(block_data, sizeof(block_data), "%ld%d%s",
             prev_block->timestamp, prev_block->nonce, prev_block->merkle_root);

    unsigned char hash_result[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char *)block_data, strlen(block_data), hash_result);
    hash_to_string(hash_result, current_block->previous_hash);
}

void broadcast_block(Block *block, UserThreadData *users, int current_user_id, int num_users)
{
    printf("User %d broadcasting a block...\n", current_user_id);

    for (int i = 0; i < num_users; i++)
    {
        if (i != current_user_id)
        {
            pthread_mutex_lock(&ledger_mutex);

            Block *new_block = (Block *)malloc(sizeof(Block));
            copy_block(new_block, block);

            add_block_to_ledger(users[i].user.ledger, new_block);

            printf("User %d received and added block from User %d\n", i, current_user_id);
            pthread_mutex_unlock(&ledger_mutex);
        }
    }
}

int verify_and_add_transaction(Transaction *transaction, User *user)
{
    if (verify_transaction_signature(transaction))
    {
        printf("Transaction verified and added to pending list\n");
        return 1;
    }
    return 0;
}

void *scenario1(void *arg)
{
    UserThreadData *user_data = (UserThreadData *)arg;
    printf("User %d executing Scenario 1: Creating genesis block\n", user_data->id);

    char self_id[KEY_SIZE + 1];
    get_rsa_key_identifier(user_data->user.rsa, self_id, KEY_SIZE);

    Transaction *tx = create_transaction(self_id, "Genesis Block Transaction", user_data->user.rsa);

    Block *genesis = create_block(1, tx);

    mine_block(genesis);

    pthread_mutex_lock(&ledger_mutex);

    add_block_to_ledger(user_data->user.ledger, genesis);

    add_block_to_ledger(global_ledger, genesis);

    pthread_mutex_unlock(&ledger_mutex);

    sleep(1);

    printf("User %d created genesis block successfully\n", user_data->id);
    return NULL;
}

void *scenario2(void *arg)
{
    UserThreadData *users = (UserThreadData *)arg;
    int sender_id = 1;
    int receiver_id = 2;

    sleep(2);

    printf("User %d executing Scenario 2: Creating a transaction\n", sender_id);

    char receiver_id_str[KEY_SIZE + 1];
    get_rsa_key_identifier(users[receiver_id].user.rsa, receiver_id_str, KEY_SIZE);

    Transaction *tx = create_transaction(receiver_id_str, "Payment of 5 coins", users[sender_id].user.rsa);

    printf("User %d created transaction to User %d\n", sender_id, receiver_id);

    if (verify_and_add_transaction(tx, &users[0].user))
    {
        printf("User 0 verified the transaction from User %d to User %d\n", sender_id, receiver_id);

        Block *new_block = create_block(1, tx);

        pthread_mutex_lock(&ledger_mutex);

        Block *latest_block = global_ledger->latest_block;

        update_block_previous_hash(new_block, latest_block);

        pthread_mutex_unlock(&ledger_mutex);

        mine_block(new_block);

        pthread_mutex_lock(&ledger_mutex);

        add_block_to_ledger(users[0].user.ledger, new_block);
        add_block_to_ledger(global_ledger, new_block);

        pthread_mutex_unlock(&ledger_mutex);

        printf("User 0 added a new block with transaction from User %d to User %d\n", sender_id, receiver_id);
    }

    return NULL;
}

void *scenario3(void *arg)
{
    UserThreadData *users = (UserThreadData *)arg;
    int malicious_id = 2;
    int victim_id = 0;

    sleep(3);

    printf("User %d executing Scenario 3: Attempting to forge a transaction as User %d\n",
           malicious_id, victim_id);

    char victim_id_str[KEY_SIZE + 1];
    get_rsa_key_identifier(users[victim_id].user.rsa, victim_id_str, KEY_SIZE);

    char self_id[KEY_SIZE + 1];
    get_rsa_key_identifier(users[malicious_id].user.rsa, self_id, KEY_SIZE);

    Transaction forged_tx;
    strcpy(forged_tx.from, victim_id_str);
    strcpy(forged_tx.to, self_id);
    strcpy(forged_tx.data, "Steal 100 coins");

    calculate_transaction_hash(&forged_tx, forged_tx.hash);

    forged_tx.sender_pubkey = NULL;
    forged_tx.sender_pubkey_len = 0;
    extract_public_key(users[malicious_id].user.rsa, &forged_tx.sender_pubkey,
                       &forged_tx.sender_pubkey_len);

    sign_transaction(&forged_tx, users[malicious_id].user.rsa);

    printf("User %d created a forged transaction, attempting to verify...\n", malicious_id);

    int verified = verify_and_add_transaction(&forged_tx, &users[1].user);

    if (verified)
    {
        printf("WARNING: Forged transaction was incorrectly verified!\n");
    }
    else
    {
        printf("Security works: Forged transaction was rejected as expected\n");
    }

    return NULL;
}

void *scenario4(void *arg)
{
    UserThreadData *users = (UserThreadData *)arg;
    int malicious_id = 1;

    sleep(4);

    printf("User %d executing Scenario 4: Attempting to create a bad block\n", malicious_id);

    pthread_mutex_lock(&ledger_mutex);

    Block *latest = global_ledger->latest_block;
    Block *tampered_block = (Block *)malloc(sizeof(Block));
    copy_block(tampered_block, latest);

    pthread_mutex_unlock(&ledger_mutex);

    strcpy(tampered_block->transactions[0].data, "Tampered data");

    calculate_merkle_root(tampered_block->transactions, tampered_block->num_transaction,
                          tampered_block->merkle_root);

    printf("User %d created a tampered block, attempting to verify...\n", malicious_id);

    int verified = verify_mined_block(tampered_block);

    if (verified)
    {
        printf("WARNING: Tampered block was incorrectly verified!\n");
    }
    else
    {
        printf("Security works: Tampered block was rejected as expected\n");
    }

    free(tampered_block);
    return NULL;
}

void *scenario5(void *arg)
{
    UserThreadData *users = (UserThreadData *)arg;
    int malicious_id = 0;

    sleep(5);

    printf("User %d executing Scenario 5: Attempting to modify transaction in existing block\n", malicious_id);

    pthread_mutex_lock(&ledger_mutex);

    Block *latest_block = users[malicious_id].user.ledger->latest_block;

    if (latest_block != NULL && latest_block->num_transaction > 0)
    {
        printf("Attempting to modify transaction in block with hash %s\n", latest_block->merkle_root);

        char original_data[MAX_DATA_SIZE];
        strcpy(original_data, latest_block->transactions[0].data);

        strcpy(latest_block->transactions[0].data, "Modified transaction data");

        calculate_transaction_hash(&latest_block->transactions[0], latest_block->transactions[0].hash);

        calculate_merkle_root(latest_block->transactions, latest_block->num_transaction,
                              latest_block->merkle_root);

        int integrity_OK = verify_mined_block(latest_block);
        if (integrity_OK)
        {
            printf("WARNING: Modified block passed mining verification!\n");
        }
        else
        {
            printf("Security works: Modified block failed mining verification as expected\n");
        }

        int tx_signature_OK = verify_transaction_signature(&latest_block->transactions[0]);
        if (tx_signature_OK)
        {
            printf("WARNING: Modified transaction passed signature verification!\n");
        }
        else
        {
            printf("Security works: Modified transaction failed signature verification as expected\n");
        }

        strcpy(latest_block->transactions[0].data, original_data);
        calculate_transaction_hash(&latest_block->transactions[0], latest_block->transactions[0].hash);
        calculate_merkle_root(latest_block->transactions, latest_block->num_transaction,
                              latest_block->merkle_root);
    }
    else
    {
        printf("No blocks or transactions available to modify\n");
    }

    pthread_mutex_unlock(&ledger_mutex);
    return NULL;
}

int main()
{
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();

    const int NUM_USERS = 3;

    global_ledger = (Ledger *)malloc(sizeof(Ledger));
    global_ledger->genesis_block = NULL;
    global_ledger->latest_block = NULL;
    global_ledger->block_count = 0;

    UserThreadData users[NUM_USERS];
    pthread_t threads[NUM_USERS + 4];

    printf("Initializing %d users...\n", NUM_USERS);

    for (int i = 0; i < NUM_USERS; i++)
    {
        users[i].id = i;

        users[i].user.ledger = (Ledger *)malloc(sizeof(Ledger));
        users[i].user.ledger->genesis_block = NULL;
        users[i].user.ledger->latest_block = NULL;
        users[i].user.ledger->block_count = 0;

        users[i].user.rsa = NULL;
        generate_key_pair(&users[i].user.rsa);

        users[i].public_user.sender_pubkey = NULL;
        users[i].public_user.sender_pubkey_len = 0;
        extract_public_key(users[i].user.rsa, &users[i].public_user.sender_pubkey,
                           &users[i].public_user.sender_pubkey_len);

        get_rsa_key_identifier(users[i].user.rsa, users[i].public_user.identifier, KEY_SIZE);

        printf("User %d initialized with ID: %s\n", i, users[i].public_user.identifier);
    }

    pthread_create(&threads[0], NULL, scenario1, &users[0]);
    pthread_create(&threads[1], NULL, scenario2, users);
    pthread_create(&threads[2], NULL, scenario3, users);
    pthread_create(&threads[3], NULL, scenario4, users);
    pthread_create(&threads[4], NULL, scenario5, users);

    for (int i = 0; i < 5; i++)
    {
        pthread_join(threads[i], NULL);
    }

    printf("\nFinal Global Ledger State:\n");
    print_ledger(global_ledger);

    for (int i = 0; i < NUM_USERS; i++)
    {
        RSA_free(users[i].user.rsa);
        free(users[i].public_user.sender_pubkey);
        free(users[i].user.ledger);
    }

    free(global_ledger);

    EVP_cleanup();
    CRYPTO_cleanup_all_ex_data();
    ERR_free_strings();

    return 0;
}
