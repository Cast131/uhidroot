CC ?= aarch64-linux-android34-clang
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong -pie

all: poc_capmod

poc_capmod: caponly.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f poc_capmod
