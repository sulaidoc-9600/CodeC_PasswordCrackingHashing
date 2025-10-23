# cracker_demo.py
# Simple demonstration: check if a plaintext password from a wordlist matches a given SHA-256 or PBKDF2 hash.
# WARNING: For education only. Do NOT use for illegal cracking.

import hashlib, binascii

def sha256_hex_of(s):
    return hashlib.sha256(s.encode()).hexdigest()

def try_wordlist_sha256(target_hash, wordlist_file):
    with open(wordlist_file, 'r', errors='ignore') as f:
        for line in f:
            pw = line.strip()
            if sha256_hex_of(pw) == target_hash:
                print("FOUND (sha256):", pw)
                return True
    print("Not found in wordlist.")
    return False

def try_wordlist_pbkdf2(target_hash_hex, salt_hex, iterations, wordlist_file):
    salt = binascii.unhexlify(salt_hex)
    with open(wordlist_file, 'r', errors='ignore') as f:
        for line in f:
            pw = line.strip()
            dk = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, iterations)
            if binascii.hexlify(dk).decode() == target_hash_hex:
                print("FOUND (pbkdf2):", pw)
                return True
    print("Not found in wordlist.")
    return False

if __name__ == "__main__":
    print("1) Try SHA-256\n2) Try PBKDF2")
    c = input("Choose: ")
    if c == '1':
        target = input("Enter target sha256 hex: ").strip()
        wl = input("Wordlist file path (one password per line): ").strip()
        try_wordlist_sha256(target, wl)
    elif c == '2':
        target = input("Enter target pbkdf2 hash hex: ").strip()
        salt = input("Enter salt hex: ").strip()
        iters = int(input("Enter iterations: ").strip())
        wl = input("Wordlist file path: ").strip()
        try_wordlist_pbkdf2(target, salt, iters, wl)
    else:
        print("Exit")
