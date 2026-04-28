#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include <openssl/rand.h>

int main(int argc, char *argv[])
{
    char *base_filename = argv[1];
    char atm_filename[1024];
    char bank_filename[1024];

    if (argc != 2) {
        printf("Usage:  init <filename>\n");
        return 62;
    }
    
    snprintf(atm_filename, sizeof(atm_filename), "%s.atm", base_filename);
    snprintf(bank_filename, sizeof(bank_filename), "%s.bank", base_filename);

    if (access(atm_filename, F_OK) == 0 || access(bank_filename, F_OK) == 0) {
        printf("Error:  one of the files already exists\n");
        return 63;
    }

    unsigned char aes_key[32];
    unsigned char hmac_key[32];
    
    if (RAND_bytes(aes_key, 32) != 1 || RAND_bytes(hmac_key, 32) != 1) {
        printf("Error creating initialization files\n");
        return 64;
    }

    FILE *atm_file = fopen(atm_filename, "wb");
    if (atm_file == NULL) {
        printf("Error creating initialization files\n");
        return 64;
    }
    if (fwrite(aes_key, 1, 32, atm_file) != 32 || fwrite(hmac_key, 1, 32, atm_file) != 32) {
        fclose(atm_file);
        printf("Error creating initialization files\n");
        return 64;
    }
    fclose(atm_file);

    FILE *bank_file = fopen(bank_filename, "wb");
    if (bank_file == NULL) {
        printf("Error creating initialization files\n");
        return 64;
    }
    if (fwrite(aes_key, 1, 32, bank_file) != 32 || fwrite(hmac_key, 1, 32, bank_file) != 32) {
        fclose(bank_file);
        printf("Error creating initialization files\n");
        return 64;
    }
    fclose(bank_file);

    printf("Successfully initialized bank state\n");
    return 0;
}