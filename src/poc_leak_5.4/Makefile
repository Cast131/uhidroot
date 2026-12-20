CC ?= aarch64-linux-android34-clang
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong -pie

all: poc_leak_5.4

poc_leak_5.4: poc.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f poc_leak_5.4
