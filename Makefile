CC = gcc
CFLAGS = -Wall -Wextra -O2 -I. -I./yyjson/src/ -pthread
LDFLAGS = -lm -pthread

SOURCES = main.c kraker.c yyjson/src/yyjson.c
OBJECTS = $(SOURCES:.c=.o)
TARGET = kraker_server

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJECTS) $(LDFLAGS)

%.o: %.c kraker.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJECTS) $(TARGET) board.json

run: $(TARGET)
	./$(TARGET)

.PHONY: all clean run

