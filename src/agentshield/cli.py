import argparse
import secrets
import sys


def main() -> None:
    parser = argparse.ArgumentParser(description="AgentShield local helper commands")
    parser.add_argument("command", choices=["generate-key", "bench"])
    args, rest = parser.parse_known_args()
    if args.command == "generate-key":
        print(secrets.token_urlsafe(32))
    elif args.command == "bench":
        from agentshield.bench.runner import main as bench
        sys.exit(bench(rest))


if __name__ == "__main__":
    main()
