CC = gcc
ASSLIBC_DIR ?= ../asslibc
CFLAGS = -Wall -Wextra -O2 -I. -I./yyjson/src/ -I$(ASSLIBC_DIR) -pthread
LDFLAGS = -lm -pthread -L$(ASSLIBC_DIR) -lasslibc

SOURCES = main.c kraker.c kraker_tls.c yyjson/src/yyjson.c
OBJECTS = $(SOURCES:.c=.o)
TARGET = kraker_server

CERT_DIR = certs
CERT = $(CERT_DIR)/cert.pem
KEY = $(CERT_DIR)/key.pem

all: $(TARGET)

$(TARGET): $(OBJECTS) $(ASSLIBC_DIR)/libasslibc.a
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJECTS) $(LDFLAGS)

%.o: %.c kraker.h
	$(CC) $(CFLAGS) -c $< -o $@

kraker_tls.o: kraker_tls.c kraker_tls.h $(ASSLIBC_DIR)/libasslibc.a
	$(CC) $(CFLAGS) -c kraker_tls.c -o $@

$(ASSLIBC_DIR)/libasslibc.a:
	$(MAKE) -C $(ASSLIBC_DIR) lib

# Self-signed certificate for local testing (requires openssl).
certs: $(CERT)

$(CERT):
	mkdir -p $(CERT_DIR)
	openssl req -x509 -newkey rsa:2048 -nodes \
	    -keyout $(KEY) -out $(CERT) -days 3650 -subj "/CN=localhost"

clean:
	rm -f $(OBJECTS) $(TARGET) board.json

run: $(TARGET)
	./$(TARGET)

.PHONY: all clean run certs
