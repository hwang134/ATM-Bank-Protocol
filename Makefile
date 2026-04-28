CC = gcc

STACK_FLAGS = -fno-stack-protector

CFLAGS = ${STACK_FLAGS} -Wall -Iutil -Iatm -Ibank -Irouter -I. -I/opt/homebrew/opt/openssl@3/include
LDFLAGS = -L/opt/homebrew/opt/openssl@3/lib -lcrypto

all: bin bin/init bin/atm bin/bank bin/router

bin:
	mkdir -p bin

bin/init : init.c
	${CC} ${CFLAGS} init.c -o bin/init ${LDFLAGS}

bin/atm : atm/atm-main.c atm/atm.c util/hash_table.c util/list.c
	${CC} ${CFLAGS} util/list.c util/hash_table.c atm/atm.c atm/atm-main.c -o bin/atm ${LDFLAGS}

bin/bank : bank/bank-main.c bank/bank.c util/hash_table.c util/list.c
	${CC} ${CFLAGS} util/list.c util/hash_table.c bank/bank.c bank/bank-main.c -o bin/bank ${LDFLAGS}

bin/router : router/router-main.c router/router.c
	${CC} ${CFLAGS} router/router.c router/router-main.c -o bin/router

test : util/list.c util/list_example.c util/hash_table.c util/hash_table_example.c
	${CC} ${CFLAGS} util/list.c util/list_example.c -o bin/list-test
	${CC} ${CFLAGS} util/list.c util/hash_table.c util/hash_table_example.c -o bin/hash-table-test

clean:
	cd bin && rm -f *
