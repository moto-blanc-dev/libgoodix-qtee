CC      ?= gcc
AR      ?= ar
CFLAGS  ?= -O2 -g
WARN    := -Wall -Wextra -Wshadow -Wno-unused-parameter
STD     := -std=c11 -D_GNU_SOURCE
ALL_CFLAGS := $(STD) $(WARN) -fPIC $(CFLAGS) -fno-lto
LDFLAGS ?=
LDLIBS  := -lpthread

LIB_SRCS := qtee_mink.c qtee_listeners.c goodix_qtee.c
LIB_OBJS := $(LIB_SRCS:.c=.o)
CLI_OBJS := goodix_qtee_cli.o

.PHONY: all clean

all: libgoodix_qtee.a goodix_qtee_cli

%.o: %.c goodix_qtee.h qtee_internal.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

libgoodix_qtee.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

goodix_qtee_cli: $(CLI_OBJS) libgoodix_qtee.a
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -o $@ $(CLI_OBJS) libgoodix_qtee.a $(LDLIBS)

clean:
	rm -f $(LIB_OBJS) $(CLI_OBJS) libgoodix_qtee.a goodix_qtee_cli
