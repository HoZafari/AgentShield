"""Fixed-function lab worker: bounded input, no arbitrary code or shell execution."""
import hashlib
import json
import sys


def main():
    raw = sys.stdin.buffer.read(4097)
    if len(raw) > 4096:
        raise ValueError("input too large")
    request = json.loads(raw)
    if type(request) is not dict or set(request) != {"operation", "data"}:
        raise ValueError("invalid input")
    if request["operation"] != "sha256" or type(request["data"]) is not str:
        raise PermissionError("operation denied")
    print(json.dumps({"digest": hashlib.sha256(request["data"].encode()).hexdigest()}))


if __name__ == "__main__":
    main()
