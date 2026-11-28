from secrets import token_urlsafe

print("Generate a local demo credential. Keep it private:")
print(token_urlsafe(32))