import base64, os; print("MEDPROTECT_AES_KEY=" + base64.b64encode(os.urandom(32)).decode())
