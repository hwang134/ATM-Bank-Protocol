/* 
 * The main program for the ATM.
 *
 * You are free to change this as necessary.
 */

#include "atm.h"
#include <stdio.h>
#include <stdlib.h>

static const char prompt[] = "ATM: ";

int main(int argc, char *argv[])
{
    char user_input[1000];

    ATM *atm = atm_create(argv[1]);

    printf("%s", prompt);
    fflush(stdout);

    if (argc != 2) {
      printf("Error opening ATM initialization file\n");
      return 64;
    }

    while (fgets(user_input, 10000,stdin) != NULL)
    {
        atm_process_command(atm, user_input);
        if (atm->user_logged_in) {
          printf("ATM (%s): ", atm->logged_in_user);
        } else {
          printf("%s", prompt);
        }
        fflush(stdout);
    }
	return EXIT_SUCCESS;
}
