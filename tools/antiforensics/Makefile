CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -fPIC

all: libhide.so

libhide.so: libhide.c
	$(CC) -shared $(CFLAGS) -o $@ $< -ldl

clean:
	rm -f libhide.so

.PHONY: all clean
