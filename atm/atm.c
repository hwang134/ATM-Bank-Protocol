#include "atm.h"
#include "ports.h"
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

int atm_validate_username(const char *username) {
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

int atm_validate_pin(const char *pin_str) {
    if (!pin_str || strlen(pin_str) != 4) {
        return 0;
    }
    for (int i = 0; i < 4; i++) {
        if (pin_str[i] < '0' || pin_str[i] > '9') {
            return 0;
        }
    }
    return 1;
}

int atm_validate_amount(const char *amt_str) {
    if (!amt_str || strlen(amt_str) == 0) {
        return 0;
    }
    for (int i = 0; amt_str[i]; i++) {
        if (amt_str[i] < '0' || amt_str[i] > '9') {
            return 0;
        }
    }
    return 1;
}

int atm_encrypt_and_auth(ATM *atm, unsigned char *plaintext, size_t plaintext_len, unsigned char *output, size_t output_max) {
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
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, atm->aes_key, iv) != 1) {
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

    if (!HMAC(EVP_sha256(), atm->hmac_key, 32, hmac_input, 16 + ciphertext_len, hmac, &hmac_len)) {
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

int atm_verify_and_decrypt(ATM *atm, unsigned char *input, size_t input_len, unsigned char *plaintext, size_t plaintext_max) {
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
    if (!HMAC(EVP_sha256(), atm->hmac_key, 32, input, input_len - 32, hmac_computed, &hmac_len)) {
        return -1;
    }
    if (memcmp(hmac_received, hmac_computed, 32) != 0) {
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return -1;
    }
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, atm->aes_key, iv) != 1) {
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

ssize_t atm_send_secure(ATM *atm, char *plaintext, size_t len) {
    unsigned char encrypted[2000];
    int encrypted_len = atm_encrypt_and_auth(atm, (unsigned char *)plaintext, len, encrypted, sizeof(encrypted));
    if (encrypted_len < 0) {
        return -1;
    }
    return atm_send(atm, (char *)encrypted, encrypted_len);
}

ssize_t atm_recv_secure(ATM *atm, char *plaintext, size_t max_len) {
    unsigned char encrypted[2000];
    ssize_t n = atm_recv(atm, (char *)encrypted, sizeof(encrypted));
    if (n <= 0) {
        return n;
    }
    int decrypted_len = atm_verify_and_decrypt(atm, encrypted, n, (unsigned char *)plaintext, max_len);
    return decrypted_len;
}

ATM* atm_create(const char *init_filename)
{
    ATM *atm = (ATM*) malloc(sizeof(ATM));
    if(atm == NULL)
    {
        perror("Could not allocate ATM");
        exit(1);
    }

    // Set up the network state
    atm->sockfd=socket(AF_INET,SOCK_DGRAM,0);

    bzero(&atm->rtr_addr,sizeof(atm->rtr_addr));
    atm->rtr_addr.sin_family = AF_INET;
    atm->rtr_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    atm->rtr_addr.sin_port=htons(ROUTER_PORT);

    bzero(&atm->atm_addr, sizeof(atm->atm_addr));
    atm->atm_addr.sin_family = AF_INET;
    atm->atm_addr.sin_addr.s_addr=inet_addr("127.0.0.1");
    atm->atm_addr.sin_port = htons(ATM_PORT);
    bind(atm->sockfd,(struct sockaddr *)&atm->atm_addr,sizeof(atm->atm_addr));

    // Set up the protocol state
    // TODO set up more, as needed
    atm->sequence_num = 0;
    atm->user_logged_in = 0;
    memset(atm->logged_in_user, 0, sizeof(atm->logged_in_user));

    FILE *init_file = fopen(init_filename, "rb");
    if (init_file == NULL) {
        exit(1);
    }
    if (fread(atm->aes_key, 1, 32, init_file) != 32 || fread(atm->hmac_key, 1, 32, init_file) != 32) {
        fclose(init_file);
        exit(1);
    }
    fclose(init_file);

    return atm;
}

void atm_free(ATM *atm)
{
    if(atm != NULL)
    {
        close(atm->sockfd);
        free(atm);
    }
}

ssize_t atm_send(ATM *atm, char *data, size_t data_len)
{
    // Returns the number of bytes sent; negative on error
    return sendto(atm->sockfd, data, data_len, 0,
                  (struct sockaddr*) &atm->rtr_addr, sizeof(atm->rtr_addr));
}

ssize_t atm_recv(ATM *atm, char *data, size_t max_data_len)
{
    // Returns the number of bytes received; negative on error
    return recvfrom(atm->sockfd, data, max_data_len, 0, NULL, NULL);
}

void atm_process_command(ATM *atm, char *command)
{
    // TODO: Implement the ATM's side of the ATM-bank protocol

	/*
	 * The following is a toy example that simply sends the
	 * user's command to the bank, receives a message from the
	 * bank, and then prints it to stdout.
	 */

	/*
    char recvline[10000];
    int n;

    atm_send(atm, command, strlen(command));
    n = atm_recv(atm,recvline,10000);
    recvline[n]=0;
    fputs(recvline,stdout);
	*/

    char cmd[256];
    char arg1[256], arg2[256];
    int num_args = sscanf(command, "%s %s %s", cmd, arg1, arg2);
    if (num_args < 1) {
        printf("Invalid command\n");
        return;
    }
    if (strcmp(cmd, "begin-session") == 0) {
        if (num_args != 2) {
            printf("Usage: begin-session <user-name>\n");
            return;
        }
        if (atm->user_logged_in) {
            printf("A user is already logged in\n");
            return;
        }
        if (!atm_validate_username(arg1)) {
            printf("Usage: begin-session <user-name>\n");
            return;
        }

        char card_filename[300];
        snprintf(card_filename, sizeof(card_filename), "%s.card", arg1);
        FILE *card_file = fopen(card_filename, "r");
        if (card_file == NULL) {
            printf("No such user\n");
            return;
        }
        char card_username[256];
        char card_pin[10];
        if (fscanf(card_file, "%s\n%s\n", card_username, card_pin) != 2) {
            fclose(card_file);
            printf("Unable to access %s's card\n", arg1);
            return;
        }
        fclose(card_file);
        if (strcmp(card_username, arg1) != 0) {
            printf("Unable to access %s's card\n", arg1);
            return;
        }

        printf("PIN? ");
        fflush(stdout);
        char entered_pin[256];
        if (fgets(entered_pin, sizeof(entered_pin), stdin) == NULL) {
            printf("Not authorized\n");
            return;
        }
        size_t pin_len = strlen(entered_pin);
        if (pin_len > 0 && entered_pin[pin_len - 1] == '\n') {
            entered_pin[pin_len - 1] = '\0';
        }
        if (!atm_validate_pin(entered_pin)) {
            printf("Not authorized\n");
            return;
        }
        char auth_msg[1000];
        sprintf(auth_msg, "AUTH|%s|%s", arg1, entered_pin);
        atm_send_secure(atm, auth_msg, strlen(auth_msg));
        char response[1000];
        int n = atm_recv_secure(atm, response, sizeof(response));
        if (n <= 0) {
            printf("Not authorized\n");
            return;
        }
        response[n] = '\0';
        if (strcmp(response, "NOUSER") == 0) {
            printf("No such user\n");
            return;
        }
        if (strcmp(response, "OK") != 0) {
            printf("Not authorized\n");
            return;
        }
        strncpy(atm->logged_in_user, arg1, sizeof(atm->logged_in_user) - 1);
        atm->logged_in_user[sizeof(atm->logged_in_user) - 1] = '\0';
        atm->user_logged_in = 1;
        printf("Authorized\n");
    } else if (strcmp(cmd, "withdraw") == 0) {
        if (num_args != 2) {
            printf("Usage: withdraw <amt>\n");
            return;
        }
        if (!atm->user_logged_in) {
            printf("No user logged in\n");
            return;
        }
        if (!atm_validate_amount(arg1)) {
            printf("Usage: withdraw <amt>\n");
            return;
        }

        char wd_msg[1000];
        sprintf(wd_msg, "WD|%s|%s", atm->logged_in_user, arg1);
        atm_send_secure(atm, wd_msg, strlen(wd_msg));
        char response[1000];
        int n = atm_recv_secure(atm, response, sizeof(response));
        if (n <= 0) {
            printf("Insufficient funds\n");
            return;
        }
        response[n] = '\0';

        if (strcmp(response, "OK") == 0) {
            printf("$%s dispensed\n", arg1);
        } else if (strcmp(response, "INSUFFICIENT") == 0) {
            printf("Insufficient funds\n");
        } else {
            printf("Insufficient funds\n");
        }
    } else if (strcmp(cmd, "balance") == 0) {
        if (num_args != 1) {
            printf("Usage: balance\n");
            return;
        }
        if (!atm->user_logged_in) {
            printf("No user logged in\n");
            return;
        }

        char bal_msg[1000];
        sprintf(bal_msg, "BAL|%s|", atm->logged_in_user);
        atm_send_secure(atm, bal_msg, strlen(bal_msg));
        char response[1000];
        int n = atm_recv_secure(atm, response, sizeof(response));
        if (n <= 0) {
            printf("$0\n");
            return;
        }
        response[n] = '\0';
        printf("$%s\n", response);
    } else if (strcmp(cmd, "end-session") == 0) {
        if (!atm->user_logged_in) {
            printf("No user logged in\n");
            return;
        }
        atm->user_logged_in = 0;
        memset(atm->logged_in_user, 0, sizeof(atm->logged_in_user));
        printf("User logged out\n");
    } else {
        printf("Invalid command\n");
    }
}
