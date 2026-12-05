# linuxy-app: Linux-only build. qnx-portwise should flag every link flag below.
CC      ?= gcc
CFLAGS  ?= -O2 -g -Wall -Wextra
LDFLAGS ?=
LIBS     = -lrt -ldl -lpthread

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
CFLAGS  += -D_GNU_SOURCE
endif

OBJS = main.o

all: linuxy-app

linuxy-app: $(OBJS)
	$(CC) $(CFLAGS) $(OBJS) -o $@ $(LDFLAGS) $(LIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f linuxy-app $(OBJS)

.PHONY: all clean
