CC      ?= gcc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Iinclude -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS := -Wl,-z,relro,-z,now
SANFLAGS := -std=c11 -O1 -g -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Iinclude -fsanitize=address,undefined -fno-omit-frame-pointer

LIB_SRCS := src/isa.c src/asm.c src/verify.c src/vm.c src/chaos.c src/report.c
CLI_SRCS := $(LIB_SRCS) src/main.c
TEST_SRCS := $(LIB_SRCS) tests/test_ironvm.c

.PHONY: all test sanitize chaos bench clean

all: ironvm

ironvm: $(CLI_SRCS) include/ironvm.h
	$(CC) $(CFLAGS) -o $@ $(CLI_SRCS) $(LDFLAGS)
	@ls -lh $@

test: $(TEST_SRCS) include/ironvm.h
	$(CC) $(CFLAGS) -o test_ironvm $(TEST_SRCS) $(LDFLAGS)
	./test_ironvm

sanitize: $(TEST_SRCS) $(CLI_SRCS) include/ironvm.h
	$(CC) $(SANFLAGS) -o test_ironvm_asan $(TEST_SRCS)
	./test_ironvm_asan
	$(CC) $(SANFLAGS) -o ironvm_asan $(CLI_SRCS)
	./ironvm_asan selftest
	./ironvm_asan chaos

chaos: ironvm
	./ironvm chaos

bench: ironvm
	./ironvm bench

clean:
	rm -f ironvm ironvm_asan test_ironvm test_ironvm_asan
