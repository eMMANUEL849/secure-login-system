import json
import os
import time
import base64
import hashlib
import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ==============================
# FILE SETTINGS
# ==============================
DB_FILE = "users.json"
ENC_DB_FILE = "users_encrypted.bin"
KEY_FILE = "file_key.key"

# ==============================
# FILE KEY (DB ONLY)
# ==============================
def load_or_create_file_key():
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return f.read()
    key = AESGCM.generate_key(bit_length=256)
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    return key

FILE_ENC_KEY = load_or_create_file_key()

# ==============================
# DATABASE ENCRYPTION
# ==============================
def encrypt_db():
    if not os.path.exists(DB_FILE):
        return
    aesgcm = AESGCM(FILE_ENC_KEY)
    nonce = os.urandom(12)
    with open(DB_FILE, "rb") as f:
        data = f.read()
    encrypted = aesgcm.encrypt(nonce, data, None)
    with open(ENC_DB_FILE, "wb") as f:
        f.write(nonce + encrypted)
    os.remove(DB_FILE)

def decrypt_db():
    if not os.path.exists(ENC_DB_FILE):
        return
    with open(ENC_DB_FILE, "rb") as f:
        data = f.read()
    nonce, ciphertext = data[:12], data[12:]
    aesgcm = AESGCM(FILE_ENC_KEY)
    decrypted = aesgcm.decrypt(nonce, ciphertext, None)
    with open(DB_FILE, "wb") as f:
        f.write(decrypted)

def cleanup_plaintext_db():
    if os.path.exists(DB_FILE):
        os.remove(DB_FILE)

# ==============================
# DATABASE HANDLING
# ==============================
def load_users():
    if not os.path.exists(DB_FILE):
        with open(DB_FILE, "w") as f:
            json.dump({}, f)
    with open(DB_FILE, "r") as f:
        return json.load(f)

def save_users(users):
    with open(DB_FILE, "w") as f:
        json.dump(users, f, indent=4)

# ==============================
# SECURITY FUNCTIONS
# ==============================
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def aes_encrypt_bytes(data, key):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    return nonce + aesgcm.encrypt(nonce, data, None)

def aes_decrypt_bytes(data, key):
    nonce, ciphertext = data[:12], data[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

# ==============================
# OTP FILE (PER USER)
# ==============================
def write_plaintext_otp(username, otp, validity=30):
    expiry = time.strftime(
        "%Y-%m-%d %H:%M:%S",
        time.localtime(time.time() + validity)
    )

    filename = f"otp_plain_{username}.txt"

    with open(filename, "w") as f:
        f.write("PLAINTEXT OTP FILE (DEMO)\n")
        f.write("-------------------------\n")
        f.write(f"Username   : {username}\n")
        f.write(f"OTP        : {otp}\n")
        f.write(f"Expires at: {expiry}\n")

    print(f"Plaintext OTP written to {filename}")
    return filename

def encrypt_otp_file(plain_file, encrypted_file, key):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    with open(plain_file, "rb") as f:
        data = f.read()

    encrypted = aesgcm.encrypt(nonce, data, None)

    with open(encrypted_file, "wb") as f:
        f.write(nonce + encrypted)

    print(f"Encrypted OTP written to {encrypted_file}")

def decrypt_otp_file(encrypted_file, decrypted_file, key):
    with open(encrypted_file, "rb") as f:
        data = f.read()

    nonce = data[:12]
    ciphertext = data[12:]

    aesgcm = AESGCM(key)
    decrypted = aesgcm.decrypt(nonce, ciphertext, None)

    with open(decrypted_file, "wb") as f:
        f.write(decrypted)

    print(f"Decrypted OTP written to {decrypted_file} (ADMIN VIEW)")

# ==============================
# REGISTRATION
# ==============================
def register_user():
    decrypt_db()
    users = load_users()

    username = input("Username: ")
    if username in users:
        print("User exists!")
        cleanup_plaintext_db()
        return

    password = input("Password: ")

    # ----------------------------
    # PHONE NUMBER VALIDATION
    # ----------------------------
    while True:
        phone = input("Phone number (digits only, e.g., 1234567890): ").strip()
        # Remove common separators
        phone_clean = phone.replace(" ", "").replace("-", "").replace("(", "").replace(")", "")
        if phone_clean.isdigit() and 7 <= len(phone_clean) <= 15:
            phone = phone_clean
            break
        print("Invalid phone number! Please enter digits only, length between 7-15.")

    users[username] = {
        "password": hash_password(password),
        "phone": phone,
        "totp_secret": pyotp.random_base32(),
        "aes_key": base64.b64encode(AESGCM.generate_key(bit_length=256)).decode()
    }

    save_users(users)
    encrypt_db()
    cleanup_plaintext_db()

    print("User registered successfully 🔒")


# ==============================
# LOGIN
# ==============================
def login_user():
    decrypt_db()
    users = load_users()

    username = input("Username: ")
    password = input("Password: ")

    if username not in users:
        print("User not found!")
        cleanup_plaintext_db()
        return

    user = users[username]
    if user["password"] != hash_password(password):
        print("Invalid password!")
        cleanup_plaintext_db()
        return

    # Generate TOTP
    totp = pyotp.TOTP(user["totp_secret"])
    otp = totp.now()
    user_key = base64.b64decode(user["aes_key"])

    # 1️⃣ Plaintext OTP (demo only)
    plain_file = write_plaintext_otp(username, otp)

    # 2️⃣ Encrypt OTP file
    encrypted_file = f"otp_encrypted_{username}.bin"
    encrypt_otp_file(plain_file, encrypted_file, user_key)

    # 3️⃣ Decrypt OTP (Admin View demo)
    decrypted_file = f"otp_decrypted_{username}.txt"
    decrypt_otp_file(encrypted_file, decrypted_file, user_key)

    # 4️⃣ Prompt user for OTP
    user_otp = input("Enter the OTP: ")
    if totp.verify(user_otp):
        print("✅ Login successful!")
    else:
        print("❌ Invalid OTP!")

    cleanup_plaintext_db()

# ==============================
# MENU
# ==============================
def main():
    while True:
        print("\n1. Register\n2. Login\n3. Exit")
        choice = input("Choice: ")

        if choice == "1":
            register_user()
        elif choice == "2":
            login_user()
        elif choice == "3":
            break

if __name__ == "__main__":
    main()
