import base64
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Load or create salt
def get_salt():
    if not os.path.exists("salt.salt"):
        salt = os.urandom(16)
        with open("salt.salt", "wb") as f:
            f.write(salt)
    else:
        with open("salt.salt", "rb") as f:
            salt = f.read()
    return salt

# Derive key from master password and salt
def get_key(master_pwd):
    salt = get_salt()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=1_200_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_pwd.encode()))

# Save a known encrypted value to verify master password
def setup_master_password(key):
    if not os.path.exists("verify.txt"):
        with open("verify.txt", "wb") as f:
            f.write(Fernet(key).encrypt(b"verify"))

# Check if master password is correct
def verify_master_password(key):
    try:
        with open("verify.txt", "rb") as f:
            encrypted = f.read()
        decrypted = Fernet(key).decrypt(encrypted)
        return decrypted == b"verify"
    except:
        return False
# Prompt for master password and derive key
master_pwd = input("What is the master password? ")
key = get_key(master_pwd)
setup_master_password(key)

# Verify master password
if not verify_master_password(key):
    print("Incorrect master password.")
    quit()

fer = Fernet(key)

# View stored passwords
def view():
    if not os.path.exists("passwords.txt"):
        print("No passwords stored yet.")
        return
    with open('passwords.txt', 'r') as f:
        for line in f.readlines():
            data = line.rstrip()
            if "|" in data:
                user, passw = data.split("|")
                try:
                    decrypted_password = fer.decrypt(passw.encode()).decode()
                    print("User:", user, "Password:", decrypted_password)
                except:
                    print(f"Could not decrypt password for {user}.")

# Add a new password
def add():
    name = input("Account name: ")
    pwd = input("Password: ")
    encrypted_pwd = fer.encrypt(pwd.encode()).decode()
    with open('passwords.txt', 'a') as f:
        f.write(name + "|" + encrypted_pwd + "\n")

# Main loop
while True:
    mode = input("Would you like to add a new password or view existing ones (view, add), press q to quit: ").lower()
    if mode == "q":
        break
    elif mode == "view":
        view()
    elif mode == "add":
        add()
    else:
        print("Invalid mode")
