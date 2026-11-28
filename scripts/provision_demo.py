from secrets import token_urlsafe


if __name__ == "__main__":
    print("Generate two separate local credentials. Store them securely; they are not saved to disk.")
    print(f"AGENTSHIELD_DEMO_KEY={token_urlsafe(32)}")
    print(f"AGENTSHIELD_REVIEWER_KEY={token_urlsafe(32)}")
