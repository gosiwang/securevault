#!/usr/bin/env bash
set -e
cd /mnt/c/clang-project/securevault

echo "=== Step 1: Generate AES key ==="
./securevault keygen --type aes

echo ""
echo "=== Step 2: List keys ==="
./securevault list

echo ""
echo "=== Step 3: Encrypt / Decrypt ==="
KEY_ID=$(./securevault list | awk 'NR==3{print $1}')
echo "Using key: $KEY_ID"
echo "Hello, SecureVault! 암호화 테스트" > /tmp/test.txt
./securevault encrypt --key "$KEY_ID" --file /tmp/test.txt
./securevault decrypt --key "$KEY_ID" --file /tmp/test.txt.enc

echo ""
echo "=== Decrypted content ==="
cat /tmp/test.txt.dec

echo ""
echo "=== Step 4: Key info ==="
./securevault info --key "$KEY_ID"

echo ""
echo "✓ All smoke tests passed!"
