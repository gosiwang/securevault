CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11 -g -O2 -D_POSIX_C_SOURCE=200809L
LDFLAGS = -lssl -lcrypto -lpthread

SRC_DIR   = src
TEST_DIR  = tests
BUILD_DIR = build

SRCS = $(SRC_DIR)/main.c    \
       $(SRC_DIR)/keygen.c  \
       $(SRC_DIR)/crypto.c  \
       $(SRC_DIR)/storage.c \
       $(SRC_DIR)/logger.c

OBJS = $(patsubst $(SRC_DIR)/%.c, $(BUILD_DIR)/%.o, $(SRCS))

TARGET      = securevault
TEST_TARGET = $(BUILD_DIR)/test_crypto

.PHONY: all clean test install

all: $(BUILD_DIR) $(TARGET)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	@echo ""
	@echo "[✓] Build successful → ./$(TARGET)"
	@echo ""

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

# ─── Test target ────────────────────────────────────────────────
LIB_OBJS = $(BUILD_DIR)/keygen.o  \
           $(BUILD_DIR)/crypto.o  \
           $(BUILD_DIR)/storage.o \
           $(BUILD_DIR)/logger.o

test: $(BUILD_DIR) $(LIB_OBJS)
	$(CC) $(CFLAGS) -I$(SRC_DIR) -o $(TEST_TARGET) \
	      $(TEST_DIR)/test_crypto.c $(LIB_OBJS) $(LDFLAGS)
	./$(TEST_TARGET)

# ─── Install to /usr/local/bin ──────────────────────────────────
install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/$(TARGET)
	@echo "[✓] Installed to /usr/local/bin/$(TARGET)"

clean:
	rm -rf $(BUILD_DIR) $(TARGET)
	@echo "[✓] Cleaned"
