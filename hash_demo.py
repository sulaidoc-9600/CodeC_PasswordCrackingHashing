# hash_demo.py
# Simple password hashing examples: SHA-256 and PBKDF2 (recommended)
# No external packages required for PBKDF2 (uses hashlib)

import hashlib, os, binascii

def sha256_hash(password):
    h = hashlib.sha256(password.encode()).hexdigest()
    print("SHA-256:", h)
    return h

def pbkdf2_hash(password, salt=None, iterations=100000):
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations)
    hash_hex = binascii.hexlify(dk).decode()
    salt_hex = binascii.hexlify(salt).decode()
    print(f"PBKDF2: salt={salt_hex} iterations={iterations} hash={hash_hex}")
    return salt_hex, iterations, hash_hex

def verify_pbkdf2(password, salt_hex, iterations, hash_hex):
    salt = binascii.unhexlify(salt_hex)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iterations)
    return binascii.hexlify(dk).decode() == hash_hex

if __name__ == "__main__":
    print("1) SHA-256 (demo)\n2) PBKDF2 (recommended)\n3) Verify PBKDF2")
    choice = input("Choose: ")
    if choice == '1':
        pw = input("Enter password: ")
        sha256_hash(pw)
    elif choice == '2':
        pw = input("Enter password: ")
        pbkdf2_hash(pw)
    elif choice == '3':
        pw = input("Enter password to verify: ")
        salt = input("Enter salt_hex: ")
        iters = int(input("Enter iterations: "))
        h = input("Enter stored hash_hex: ")
        ok = verify_pbkdf2(pw, salt, iters, h)
        print("Verified:" , ok)
    else:
        print("Exit")
