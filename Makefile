# LLM Generated Code Begins
# Makefile for C-Shark (Multi-file version)

# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra
LIBS = -lpcap

# Target executable
TARGET = cshark

# Source files
# All .c files in the current directory
SRC = $(wildcard *.c)

# Object files
# Replaces .c with .o for each source file
OBJ = $(SRC:.c=.o)

# Default rule
all: $(TARGET)

# Rule to link the object files into the final executable
$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJ) $(LIBS)

# Rule to compile a .c file into a .o object file
%.o: %.c cshark.h
	$(CC) $(CFLAGS) -c $< -o $@

# Clean rule
clean:
	rm -f $(TARGET) $(OBJ)
# LLM Generated Code Ends