# Design Document — ATM-Bank Secure Protocol

**Project Group 37 — CMSC 414**

---

## 1. System Overview

Our system implements a secure ATM-bank protocol in which an ATM client
communicates with a bank server over an untrusted network.  An adversarial
router sits between the two and can inspect, modify, drop, duplicate, or
fabricate packets in either direction.  The protocol uses symmetric-key
cryptography (established out-of-band during initialization) to guarantee
confidentiality, integrity, and authenticity of every message exchanged
between the ATM and the bank.

The system comprises four programs:

| Program | Role |
|---------|------|
| `init`  | One-time key generation; produces matching `.atm` and `.bank` files |
| `bank`  | Authoritative account store; accepts local console commands and remote ATM requests |
| `atm`   | User-facing client; reads card files, prompts for PINs, and relays operations to the bank |
| `router`| Forwards UDP datagrams between ATM (port 32002) and bank (port 32001) via port 32000 |

---

## 2. Initialization — `init` Program

### Procedure

1. Accept a single command-line argument `<filename>`.
2. Check that neither `<filename>.atm` nor `<filename>.bank` already exists.
   If either exists, abort with an error (exit code 63).
3. Generate two 256-bit (32-byte) cryptographically random keys using
   `RAND_bytes` from OpenSSL:
   - **AES-256 encryption key** (`aes_key`, 32 bytes)
   - **HMAC-SHA256 authentication key** (`hmac_key`, 32 bytes)
4. Write both keys (64 bytes total) into `<filename>.atm`.
5. Write both keys (64 bytes total) into `<filename>.bank`.
6. Print `Successfully initialized bank state` and exit with code 0.

### Key Generation Code (`init.c`)

```c
unsigned char aes_key[32];
unsigned char hmac_key[32];

if (RAND_bytes(aes_key, 32) != 1 || RAND_bytes(hmac_key, 32) != 1) {
    printf("Error creating initialization files\n");
    return 64;
}

FILE *atm_file = fopen(atm_filename, "wb");
fwrite(aes_key, 1, 32, atm_file);
fwrite(hmac_key, 1, 32, atm_file);
fclose(atm_file);

FILE *bank_file = fopen(bank_filename, "wb");
fwrite(aes_key, 1, 32, bank_file);
fwrite(hmac_key, 1, 32, bank_file);
fclose(bank_file);
```

### File Format — `.atm` and `.bank`

Both files contain identical content (64 bytes, binary):

```
Offset  Length  Description
------  ------  -----------
0       32      AES-256-CBC encryption key
32      32      HMAC-SHA256 authentication key
```

### Security Rationale

The `init` program is run in a trusted environment before any adversary is
present.  The resulting files are distributed securely: `.bank` is given to
the bank server and `.atm` is installed on the ATM machine.  Per the threat
model, attackers cannot read these files.  Because both files contain the
same symmetric keys, the ATM and bank share a secret that enables
authenticated, encrypted communication without a key-exchange protocol.

---

## 3. Card File Format — `<user>.card`

When the bank creates a user via `create-user`, it writes a `.card` file in
the current working directory.  The file is plain text with the format:

```
<username>\n
<pin>\n
```

For example, `Alice.card` contains:

```
Alice
1234
```

### Card Creation Code (`bank.c` — inside `create-user`)

```c
char card_filename[300];
snprintf(card_filename, sizeof(card_filename), "%s.card", arg1);
FILE *card_file = fopen(card_filename, "wb");
if (card_file == NULL) {
    printf("Error creating card file for user %s\n", arg1);
    return;
}
fprintf(card_file, "%s\n%04u\n", arg1, pin);
fclose(card_file);
```

### Card Reading Code (`atm.c` — inside `begin-session`)

```c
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
```

The card file is used by the ATM during `begin-session` to verify that the
user presenting the card matches the claimed identity before the PIN is
even requested.  The card file stores the PIN so the ATM can include it in
the encrypted authentication request to the bank.

---

## 4. Message Protocol — ATM ↔ Bank Communication

### 4.1 Transport

All communication uses UDP datagrams routed through the router process.
Messages are encrypted and authenticated before being placed on the wire.

### 4.2 Cryptographic Envelope

Every message (in both directions) is wrapped in the following envelope
before transmission:

```
+--------+------------------+----------+
|  IV    |   Ciphertext     |   HMAC   |
| 16 B   |   variable       |   32 B   |
+--------+------------------+----------+
```

**Encryption (Encrypt-then-MAC) — `atm_encrypt_and_auth` / `bank_encrypt_and_auth`:**

```c
// 1. Generate fresh random IV
unsigned char iv[16];
RAND_bytes(iv, 16);

// 2. AES-256-CBC encrypt
EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, atm->aes_key, iv);
EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len);
ciphertext_len = len;
EVP_EncryptFinal_ex(ctx, ciphertext + len, &len);
ciphertext_len += len;
EVP_CIPHER_CTX_free(ctx);

// 3. HMAC-SHA256 over IV || Ciphertext
unsigned char hmac_input[2048];
memcpy(hmac_input, iv, 16);
memcpy(hmac_input + 16, ciphertext, ciphertext_len);
HMAC(EVP_sha256(), atm->hmac_key, 32, hmac_input, 16 + ciphertext_len, hmac, &hmac_len);

// 4. Assemble: IV || Ciphertext || HMAC
memcpy(output, iv, 16);
memcpy(output + 16, ciphertext, ciphertext_len);
memcpy(output + 16 + ciphertext_len, hmac, 32);
```

**Decryption (Verify-then-Decrypt) — `atm_verify_and_decrypt` / `bank_verify_and_decrypt`:**

```c
// 1. Minimum length check
if (input_len < 48) return -1;

// 2. Extract components
memcpy(iv, input, 16);
memcpy(hmac_received, input + input_len - 32, 32);
int ciphertext_len = input_len - 48;
unsigned char *ciphertext = input + 16;

// 3. Verify HMAC over IV || Ciphertext
HMAC(EVP_sha256(), atm->hmac_key, 32, input, input_len - 32, hmac_computed, &hmac_len);
if (memcmp(hmac_received, hmac_computed, 32) != 0) {
    return -1;  // Tampered or forged — silently drop
}

// 4. Decrypt only after HMAC passes
EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, atm->aes_key, iv);
EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len);
plaintext_len = len;
EVP_DecryptFinal_ex(ctx, plaintext + len, &len);
plaintext_len += len;
EVP_CIPHER_CTX_free(ctx);
```

### 4.3 Plaintext Message Formats

Messages use a pipe-delimited (`|`) format. The message type is always the
first field.

#### ATM → Bank Messages

| Message Type | Format | Description |
|---|---|---|
| Authentication | `AUTH\|<username>\|<pin>` | Requests login verification for user with given PIN |
| Balance query | `BAL\|<username>\|` | Requests the current balance for user |
| Withdrawal | `WD\|<username>\|<amount>` | Requests withdrawal of `<amount>` from user's account |

Example ATM-side message construction:

```c
// Authentication
sprintf(auth_msg, "AUTH|%s|%s", arg1, entered_pin);
atm_send_secure(atm, auth_msg, strlen(auth_msg));

// Withdrawal
sprintf(wd_msg, "WD|%s|%s", atm->logged_in_user, arg1);
atm_send_secure(atm, wd_msg, strlen(wd_msg));

// Balance
sprintf(bal_msg, "BAL|%s|", atm->logged_in_user);
atm_send_secure(atm, bal_msg, strlen(bal_msg));
```

#### Bank → ATM Responses

| Response | Meaning |
|---|---|
| `OK` | Operation succeeded (authentication passed, or withdrawal approved) |
| `FAIL` | Authentication failed (wrong PIN) |
| `NOUSER` | The specified user does not exist in the bank's records |
| `INSUFFICIENT` | Insufficient funds for the requested withdrawal |
| `<number>` | (In response to `BAL`) The user's current balance as an unsigned integer |

Example bank-side remote command processing:

```c
// Parse the decrypted plaintext
int num_parsed = sscanf((char *)plaintext, "%[^|]|%[^|]|%s", msg_type, username, data);
User *user = (User *)hash_table_find(bank->users_table, username);

if (strcmp(msg_type, "AUTH") == 0) {
    if (user == NULL) {
        sprintf(response, "NOUSER");
    } else if (user->pin == atoi(data)) {
        sprintf(response, "OK");
    } else {
        sprintf(response, "FAIL");
    }
    bank_send_secure(bank, response, strlen(response));

} else if (strcmp(msg_type, "WD") == 0) {
    unsigned int amount = atoi(data);
    if (user->balance < amount) {
        sprintf(response, "INSUFFICIENT");
    } else {
        user->balance -= amount;
        sprintf(response, "OK");
    }
    bank_send_secure(bank, response, strlen(response));

} else if (strcmp(msg_type, "BAL") == 0) {
    sprintf(response, "%u", user->balance);
    bank_send_secure(bank, response, strlen(response));
}
```

### 4.4 Protocol Flows

#### Authentication (`begin-session`)

```
ATM                                      Bank
 |                                        |
 |  Read <user>.card from disk            |
 |  Prompt user: "PIN? "                  |
 |  User enters PIN                       |
 |                                        |
 |--- Encrypt(AUTH|<user>|<pin>) -------->|
 |                                        |  Look up user in hash table
 |                                        |  Compare PIN
 |<-- Encrypt(OK / FAIL / NOUSER) --------|
 |                                        |
 |  If OK: set session state              |
 |  Print "Authorized"                    |
```

#### Balance Inquiry (`balance`)

```
ATM                                      Bank
 |                                        |
 |--- Encrypt(BAL|<user>|) ------------->|
 |                                        |  Look up balance
 |<-- Encrypt(<balance>) ----------------|
 |                                        |
 |  Print "$<balance>"                    |
```

#### Withdrawal (`withdraw`)

```
ATM                                      Bank
 |                                        |
 |--- Encrypt(WD|<user>|<amount>) ------>|
 |                                        |  Check balance >= amount
 |                                        |  If so, deduct amount
 |<-- Encrypt(OK / INSUFFICIENT) --------|
 |                                        |
 |  If OK: Print "$<amount> dispensed"    |
```

---

## 5. Bank Internal State

The bank stores user accounts in an in-memory hash table
(`hash_table_create(100)`).  Each entry is a `User` struct:

```c
typedef struct _User {
    char username[256];
    unsigned int pin;
    unsigned int balance;
} User;
```

User creation stores the struct in the hash table keyed by username:

```c
User *new_user = (User *)malloc(sizeof(User));
strncpy(new_user->username, arg1, sizeof(new_user->username) - 1);
new_user->username[sizeof(new_user->username) - 1] = '\0';
new_user->pin = pin;
new_user->balance = balance;
hash_table_add(bank->users_table, new_user->username, new_user);
```

Users are created at runtime via the `create-user` console command.  There
are no pre-existing accounts.  The bank validates all inputs:

- Usernames must match `[a-zA-Z]+` and be at most 250 characters.
- PINs must be exactly 4 digits (`[0-9]{4}`).
- Balances and amounts must be non-negative integers representable as `int`.

---

## 6. Vulnerabilities Considered and Countermeasures

### Vulnerability 1: Eavesdropping / Message Confidentiality

**Attack:** An adversary controlling the router can read all packets
passing between the ATM and the bank.  Without encryption, the adversary
could observe usernames, PINs, balances, and withdrawal amounts in
plaintext.

**Countermeasure (Implemented):** All messages between the ATM and bank are
encrypted using **AES-256-CBC** with a 256-bit key shared via the `init`
files.  A fresh random 16-byte IV is generated (via `RAND_bytes`) for
every message, ensuring that identical plaintexts produce different
ciphertexts (semantic security).  The encryption key is never transmitted
over the network — it is pre-shared through the secure initialization
files, which the attacker cannot access per the threat model.

```c
// Fresh IV per message prevents ciphertext correlation
unsigned char iv[16];
if (!RAND_bytes(iv, 16)) { return -1; }
EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, atm->aes_key, iv);
```

### Vulnerability 2: Message Tampering / Integrity Violation

**Attack:** An adversary could modify packets in transit.  For example,
the attacker could intercept a withdrawal request and change the amount
field to a larger value, or alter a bank response from `INSUFFICIENT` to
`OK`, causing the ATM to dispense money not backed by the account.

**Countermeasure (Implemented):** Every message is authenticated with
**HMAC-SHA256** using a dedicated 32-byte authentication key (separate from
the encryption key).  We use the **Encrypt-then-MAC** construction: the
HMAC is computed over `IV || Ciphertext`, covering the entire transmitted
payload.  On receipt, the HMAC is verified **before** decryption.  If the
HMAC does not match, the message is silently dropped.

```c
// HMAC computed over IV || Ciphertext (Encrypt-then-MAC)
unsigned char hmac_input[2048];
memcpy(hmac_input, iv, 16);
memcpy(hmac_input + 16, ciphertext, ciphertext_len);
HMAC(EVP_sha256(), atm->hmac_key, 32, hmac_input, 16 + ciphertext_len, hmac, &hmac_len);

// On receive: verify before decrypt
if (memcmp(hmac_received, hmac_computed, 32) != 0) {
    return -1;  // Tampered — drop message
}
```

### Vulnerability 3: Message Fabrication / Injection

**Attack:** An adversary could craft entirely new messages and inject them
into the channel.  For example, the attacker could send a fabricated
`WD|Alice|99999` message to the bank, attempting to withdraw funds without
any legitimate ATM session.  Alternatively, the attacker could send a
fabricated `OK` response to the ATM, tricking it into thinking a
withdrawal was approved.

**Countermeasure (Implemented):** Since the attacker does not possess
either the AES encryption key or the HMAC authentication key, any
fabricated message will fail HMAC verification on the receiving end.  The
bank discards invalid messages silently in `bank_process_remote_command`:

```c
// bank.c — bank_process_remote_command
unsigned char plaintext[2000];
int plaintext_len = bank_verify_and_decrypt(bank, (unsigned char *)command, len,
                                            plaintext, sizeof(plaintext));
if (plaintext_len < 0) {
    return;  // HMAC failed or decrypt failed — silently ignore
}
```

The ATM similarly rejects forged responses:

```c
// atm.c — inside begin-session
int n = atm_recv_secure(atm, response, sizeof(response));
if (n <= 0) {
    printf("Not authorized\n");
    return;  // Forged or corrupted response — reject
}
```

### Vulnerability 4: Input Validation Attacks / Malformed Data

**Attack:** An adversary (or malicious user at the ATM console) could
supply crafted inputs — excessively long usernames, non-numeric PINs,
negative withdrawal amounts, or amounts causing integer overflow — to
trigger buffer overflows, corrupt memory, or manipulate account balances.

**Countermeasure (Implemented):** Both the ATM and the bank perform strict
input validation on all user-supplied data:

**Username validation** — only `[a-zA-Z]`, max 250 chars:

```c
int validate_username(const char *username) {
    if (!username || strlen(username) == 0 || strlen(username) > 250) return 0;
    for (int i = 0; username[i]; i++) {
        char c = username[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) return 0;
    }
    return 1;
}
```

**PIN validation** — exactly 4 digits:

```c
int atm_validate_pin(const char *pin_str) {
    if (!pin_str || strlen(pin_str) != 4) return 0;
    for (int i = 0; i < 4; i++) {
        if (pin_str[i] < '0' || pin_str[i] > '9') return 0;
    }
    return 1;
}
```

**Amount validation with overflow protection** (`bank.c`):

```c
int validate_amount(const char *amt_str, unsigned int *amt_out) {
    if (!amt_str || strlen(amt_str) == 0) return 0;
    for (int i = 0; amt_str[i]; i++) {
        if (amt_str[i] < '0' || amt_str[i] > '9') return 0;
    }
    unsigned long long val = strtoull(amt_str, NULL, 10);
    if (val > INT_MAX) return 0;
    *amt_out = (unsigned int)val;
    return 1;
}

// Deposit overflow check:
if ((unsigned long long)user->balance + amount > INT_MAX) {
    printf("Too rich for this program\n");
    return;
}
```

**Buffer-safe string operations** used throughout:

```c
// Bounded sscanf format specifiers
int num_args = sscanf(command, "%255s %255s %255s %255s", cmd, arg1, arg2, arg3);

// snprintf instead of sprintf for filenames
snprintf(card_filename, sizeof(card_filename), "%s.card", arg1);

// strncpy with explicit null termination
strncpy(atm->logged_in_user, arg1, sizeof(atm->logged_in_user) - 1);
atm->logged_in_user[sizeof(atm->logged_in_user) - 1] = '\0';
```

### Vulnerability 5: Unauthorized Session Actions

**Attack:** A user (or attacker) could attempt to perform operations
(withdraw, balance, end-session) without being authenticated, or attempt
to begin a second concurrent session while one is already active.  This
could allow unauthorized access to another user's funds or session
hijacking.

**Countermeasure (Implemented):** The ATM maintains explicit session state
via a `user_logged_in` flag and `logged_in_user` field:

```c
typedef struct _ATM {
    // ... networking fields ...
    unsigned char aes_key[32];
    unsigned char hmac_key[32];
    unsigned int sequence_num;
    char logged_in_user[256];
    int user_logged_in;
} ATM;
```

Every command checks the session state before proceeding:

```c
// Prevent duplicate sessions
if (strcmp(cmd, "begin-session") == 0) {
    if (atm->user_logged_in) {
        printf("A user is already logged in\n");
        return;
    }
    // ... authenticate ...
}

// Require active session for operations
} else if (strcmp(cmd, "withdraw") == 0) {
    if (!atm->user_logged_in) {
        printf("No user logged in\n");
        return;
    }
    // ... process withdrawal ...
}

// Clean session teardown
} else if (strcmp(cmd, "end-session") == 0) {
    if (!atm->user_logged_in) {
        printf("No user logged in\n");
        return;
    }
    atm->user_logged_in = 0;
    memset(atm->logged_in_user, 0, sizeof(atm->logged_in_user));
    printf("User logged out\n");
}
```

The ATM requires **both** a valid card file (containing the correct
username) **and** a valid PIN verified by the bank to authorize a
session, implementing two-factor authentication (something you have +
something you know).

---

## 7. Additional Security Considerations

### Separate Encryption and Authentication Keys

We use **two distinct 256-bit keys** — one for AES-256-CBC encryption and
one for HMAC-SHA256 authentication.  Using separate keys for encryption and
authentication is a cryptographic best practice that prevents potential
interactions between the two primitives.

### Encrypt-then-MAC Construction

We chose the **Encrypt-then-MAC** paradigm (encrypt the plaintext, then
compute HMAC over the ciphertext).  This is the recommended construction
because:

1. The MAC protects the ciphertext, so we can reject tampered messages
   **before** performing any decryption, avoiding potential padding oracle
   attacks.
2. It provides both IND-CPA and INT-CTXT security when the underlying
   encryption and MAC schemes are secure.

### Fresh IV Per Message

Every encrypted message uses a freshly generated random IV (via
`RAND_bytes`), ensuring that even if the same plaintext is sent multiple
times, the ciphertext will differ each time.  This prevents an attacker
from detecting repeated operations or performing known-plaintext
correlation attacks.

### Card File as a Second Factor

Authentication requires both the `.card` file (representing the physical
ATM card — "something you have") and the correct PIN ("something you
know").  Per the threat model, an adversary who has only the PIN but not
the card, or vice versa, cannot authenticate.

---

## 8. Known Limitations

The following are threats we are aware of but did not fully mitigate:

- **Replay attacks:** The current implementation does not include sequence
  numbers or timestamps in the encrypted payload, so an attacker could
  potentially replay a previously captured valid message.  A sequence
  number field exists in the ATM and bank structs but is not yet
  incorporated into the message format.

- **Denial of service:** An attacker controlling the router can always drop
  all packets, preventing the ATM from communicating with the bank.  This
  is inherent to the threat model (the attacker controls the network) and
  cannot be fully mitigated without out-of-band communication.

- **Timing-based HMAC comparison:** We use `memcmp` for HMAC verification
  rather than a constant-time comparison function.  In theory, this could
  leak information about how many bytes of the HMAC match, but exploiting
  this over a UDP network with variable latency is impractical.
