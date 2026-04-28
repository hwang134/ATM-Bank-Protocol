#include "bank.h"
#include "../util/hash_table.h"
#include "ports.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

typedef struct _User {
    char username[256];
    unsigned int pin;
    unsigned int balance;
} User;

int validate_username(const char *username) {
    if (!username || strlen(username) == 0 || strlen(username) > 250) {
        return 0;
    }
    for (int i = 0; username[i]; i++) {
        char c = username[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
            return 0;
        }
    }
    return 1;
}

int validate_pin(const char *pin_str, unsigned int *pin_out) {
    if (!pin_str || strlen(pin_str) != 4) {
        return 0;
    }
    for (int i = 0; i < 4; i++) {
        if (pin_str[i] < '0' || pin_str[i] > '9') {
            return 0;
        }
    }
    *pin_out = atoi(pin_str);
    return 1;
}

int validate_amount(const char *amt_str, unsigned int *amt_out) {
    if (!amt_str || strlen(amt_str) == 0) {
        return 0;
    }
    for (int i = 0; amt_str[i]; i++) {
        if (amt_str[i] < '0' || amt_str[i] > '9') {
            return 0;
        }
    }
    unsigned long long val = strtoull(amt_str, NULL, 10);
    if (val > INT_MAX) {
        return 0;
    }
    *amt_out = (unsigned int)val;
    return 1;
}

int bank_encrypt_and_auth(Bank *bank, unsigned char *plaintext, size_t plaintext_len, unsigned char *output, size_t output_max) {
    unsigned char iv[16];
    unsigned char ciphertext[2000];
    unsigned char hmac[32];
    int ciphertext_len;

    if (!RAND_bytes(iv, 16)) {
        return -1;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return -1;
    }
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, bank->aes_key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    int len;
    if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len = len;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len += len;
    EVP_CIPHER_CTX_free(ctx);

    unsigned char hmac_input[2048];
    memcpy(hmac_input, iv, 16);
    memcpy(hmac_input + 16, ciphertext, ciphertext_len);
    unsigned int hmac_len;

    if (!HMAC(EVP_sha256(), bank->hmac_key, 32, hmac_input, 16 + ciphertext_len, hmac, &hmac_len)) {
        return -1;  
    }
    int total_len = 16 + ciphertext_len + 32;
    if (total_len > output_max) {  
        return -1;
    }

    memcpy(output, iv, 16);
    memcpy(output + 16, ciphertext, ciphertext_len);
    memcpy(output + 16 + ciphertext_len, hmac, 32);
    return total_len;
}

int bank_verify_and_decrypt(Bank *bank, unsigned char *input, size_t input_len, unsigned char *plaintext, size_t plaintext_max) {  
    if (input_len < 48) {
        return -1;
    }
    unsigned char iv[16];  
    unsigned char hmac_received[32];
    unsigned char hmac_computed[32];
    int ciphertext_len = input_len - 48;
    unsigned char *ciphertext = input + 16;
    memcpy(iv, input, 16);  
    memcpy(hmac_received, input + input_len - 32, 32);
    unsigned int hmac_len;
    if (!HMAC(EVP_sha256(), bank->hmac_key, 32, input, input_len - 32, hmac_computed, &hmac_len)) {
        return -1;
    }
    if (memcmp(hmac_received, hmac_computed, 32) != 0) {
        return -1;
    }
  
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  
    if (!ctx) {
        return -1;
    }
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, bank->aes_key, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    int len, plaintext_len;
    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len) != 1) {    
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len = len;
    if (EVP_DecryptFinal_ex(ctx, plaintext + len, &len) != 1) {    
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len += len;
    EVP_CIPHER_CTX_free(ctx);
    return plaintext_len;
}

ssize_t bank_send_secure(Bank *bank, char *plaintext, size_t len) {
    unsigned char encrypted[2000];
    int encrypted_len = bank_encrypt_and_auth(bank, (unsigned char *)plaintext,
    len, encrypted, sizeof(encrypted));
    if (encrypted_len < 0) {
        return -1;
    }
    return bank_send(bank, (char *)encrypted, encrypted_len);
}

Bank *bank_create(const char *init_filename)
{
    Bank *bank = (Bank*) malloc(sizeof(Bank));
    if(bank == NULL)
    {
        perror("Could not allocate Bank");
        exit(1);
    }

    // Set up the network state
    bank->sockfd=socket(AF_INET,SOCK_DGRAM,0);

    bzero(&bank->rtr_addr,sizeof(bank->rtr_addr));
    bank->rtr_addr.sin_family = AF_INET;
    bank->rtr_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    bank->rtr_addr.sin_port=htons(ROUTER_PORT);

    bzero(&bank->bank_addr, sizeof(bank->bank_addr));
    bank->bank_addr.sin_family = AF_INET;
    bank->bank_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    bank->bank_addr.sin_port = htons(BANK_PORT);
    bind(bank->sockfd,(struct sockaddr *)&bank->bank_addr,sizeof(bank->bank_addr));

    // Set up the protocol state
    // TODO set up more, as needed

    bank->sequence_num = 0;

    bank->users_table = hash_table_create(100);


    FILE *init_file = fopen(init_filename, "rb");

    if (init_file == NULL) {

        fprintf(stderr, "Error opening init file in bank_create\n");

        exit(1);

    }

    if (fread(bank->aes_key, 1, 32, init_file) != 32 || fread(bank->hmac_key, 1, 32, init_file) != 32) {
        fprintf(stderr, "Error reading keys from init file\n");
        fclose(init_file);
        exit(1);
    }
    fclose(init_file);
  return bank;
}

void bank_free(Bank *bank)
{
    if(bank != NULL)
    {
        close(bank->sockfd);
        free(bank);
    }
}

ssize_t bank_send(Bank *bank, char *data, size_t data_len)
{
    // Returns the number of bytes sent; negative on error
    return sendto(bank->sockfd, data, data_len, 0,
                  (struct sockaddr*) &bank->rtr_addr, sizeof(bank->rtr_addr));
}

ssize_t bank_recv(Bank *bank, char *data, size_t max_data_len)
{
    // Returns the number of bytes received; negative on error
    return recvfrom(bank->sockfd, data, max_data_len, 0, NULL, NULL);
}

void bank_process_local_command(Bank *bank, char *command, size_t len)
{
    // TODO: Implement the bank's local commands
    char cmd[256];
    char arg1[256], arg2[256], arg3[256];
    int num_args = sscanf(command, "%255s %255s %255s %255s", cmd, arg1, arg2, arg3);
    if (num_args < 1) {
        printf("Invalid command\n");
        return;
    }

    if (strcmp(cmd, "create-user") == 0) {  
        if (num_args != 4) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }
        if (!validate_username(arg1)) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }
        unsigned int pin;
        if (!validate_pin(arg2, &pin)) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }
        unsigned int balance;
        if (!validate_amount(arg3, &balance)) {
            printf("Usage:  create-user <user-name> <pin> <balance>\n");
            return;
        }
        if (hash_table_find(bank->users_table, arg1) != NULL) {
            printf("Error:  user %s already exists\n", arg1);
            return;
        }

        char card_filename[300];
        snprintf(card_filename, sizeof(card_filename), "%s.card", arg1);
        FILE *card_file = fopen(card_filename, "wb");
        if (card_file == NULL) {
            printf("Error creating card file for user %s\n", arg1);
            return;
        }
        fprintf(card_file, "%s\n%04u\n", arg1, pin);
        fclose(card_file);

        User *new_user = (User *)malloc(sizeof(User));
        strncpy(new_user->username, arg1, sizeof(new_user->username) - 1);
        new_user->username[sizeof(new_user->username) - 1] = '\0';
        new_user->pin = pin;
        new_user->balance = balance;
        hash_table_add(bank->users_table, new_user->username, new_user);
        printf("Created user %s\n", arg1);
    } else if (strcmp(cmd, "deposit") == 0) {
        if (num_args != 3) {
            printf("Usage:  deposit <user-name> <amt>\n");
            return;
        }
        if (!validate_username(arg1)) {
            printf("Usage:  deposit <user-name> <amt>\n");
            return;
        }
        unsigned int amount;
        if (!validate_amount(arg2, &amount)) {
            printf("Usage:  deposit <user-name> <amt>\n");
            return;
        }

        User *user = (User *)hash_table_find(bank->users_table, arg1);
        if (user == NULL) {
            printf("No such user\n");
            return;
        }

        if ((unsigned long long)user->balance + amount > INT_MAX) {
            printf("Too rich for this program\n");
            return;
        }
        
        user->balance += amount;
        printf("$%u added to %s's account\n", amount, arg1);
    } else if (strcmp(cmd, "balance") == 0) {
    if (num_args != 2) {
      printf("Usage:  balance <user-name>\n");
      return;
    }
    if (!validate_username(arg1)) {
      printf("Usage:  balance <user-name>\n");
      return;
    }

    User *user = (User *)hash_table_find(bank->users_table, arg1);
    if (user == NULL) {
      printf("No such user\n");
      return;
    }
    printf("$%u\n", user->balance);
    } else {
        printf("Invalid command\n");
    }
}

void bank_process_remote_command(Bank *bank, char *command, size_t len)
{
    // TODO: Implement the bank side of the ATM-bank protocol

	/*
	 * The following is a toy example that simply receives a
	 * string from the ATM, prepends "Bank got: " and echoes 
	 * it back to the ATM before printing it to stdout.
	 */

	/*
    char sendline[1000];
    command[len]=0;
    sprintf(sendline, "Bank got: %s", command);
    bank_send(bank, sendline, strlen(sendline));
    printf("Received the following:\n");
    fputs(command, stdout);
	*/
    unsigned char plaintext[2000];
    int plaintext_len = bank_verify_and_decrypt(bank, (unsigned char *)command, len, plaintext, sizeof(plaintext));
    if (plaintext_len < 0) {
        return;
    }
    plaintext[plaintext_len] = '\0';
    char msg_type[10];
    char username[256];
    char data[256];
    int num_parsed = sscanf((char *)plaintext, "%[^|]|%[^|]|%s", msg_type, username, data);

    if (num_parsed < 2) {
        return;
    }
    User *user = (User *)hash_table_find(bank->users_table, username);
    char response[1000];
    if (strcmp(msg_type, "AUTH") == 0) {
        if (num_parsed != 3) {
            sprintf(response, "FAIL");
            bank_send_secure(bank, response, strlen(response));
            return;
        }
        if (user == NULL) {
            sprintf(response, "NOUSER");  
            bank_send_secure(bank, response, strlen(response));
            return;
        }
        unsigned int pin = atoi(data);
        if (user->pin == pin) {
            sprintf(response, "OK");
        } else {
            sprintf(response, "FAIL");
        }
        bank_send_secure(bank, response, strlen(response));
    } else if (strcmp(msg_type, "BAL") == 0) {
        if (user == NULL) {
            sprintf(response, "NOUSER");
        } else {
            sprintf(response, "%u", user->balance);
        }
        bank_send_secure(bank, response, strlen(response));
  
    } else if (strcmp(msg_type, "WD") == 0) {
        if (num_parsed != 3) {
            sprintf(response, "FAIL");
            bank_send_secure(bank, response, strlen(response));
            return;
        }
        if (user == NULL) {
            sprintf(response, "NOUSER");
            bank_send_secure(bank, response, strlen(response));
            return;
        }
        unsigned int amount = atoi(data);
        if (user->balance < amount) {
            sprintf(response, "INSUFFICIENT");
        } else {
            user->balance -= amount;
            sprintf(response, "OK");
        }
        bank_send_secure(bank, response, strlen(response));
    }
}