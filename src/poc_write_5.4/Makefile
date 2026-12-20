CC ?= aarch64-linux-android34-clang
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong -pie

all: poc_write_5.4

poc_write_5.4: selinux_only.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f poc_write_5.4
