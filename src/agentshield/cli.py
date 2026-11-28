import argparse
import secrets


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentShield local helper commands")
    parser.add_argument("command", choices=["generate-key"])
    args = parser.parse_args()
    if args.command == "generate-key":
        print(secrets.token_urlsafe(32))


if __name__ == "__main__":
    main()