CC = gcc
CFLAGS = -Wall -O2

TARGET = pcap-test

SRC = main.c

$(TARGET): $(SRC)
		$(CC) $(CFLAGS) -o $(TARGET) $(SRC) -lpcap

clean:
	rm -rf $(TARGET)
