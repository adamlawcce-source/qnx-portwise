# clean-posix-app: portable build. io-sock and inotify need their QNX
# libraries, so -l socket and -l fsnotify are present (both exist on QNX).
CC       ?= gcc
CFLAGS   ?= -O2 -g -Wall -Wextra -std=c11
LDFLAGS  ?=
LIBS      = -l socket -l fsnotify -lm

OBJS = main.o

all: clean-posix-app

clean-posix-app: $(OBJS)
	$(CC) $(CFLAGS) $(OBJS) -o $@ $(LDFLAGS) $(LIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f clean-posix-app $(OBJS)

.PHONY: all clean
