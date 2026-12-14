import json
from scanner import scan_network
from diagnoser import diagnose
from security_assessment import assess_network


def main():
    data = scan_network(log=lambda m: print(f"[scan] {m}"))
    print(json.dumps(data, indent=2))
    security = assess_network(data)
    print("[security assessment]")
    print(json.dumps(security, indent=2))
    result = diagnose(data, log=lambda m: print(f"[ai]   {m}"))
    print(f"\n[{result['key']}] {result['conclusion']}")
    print(f"Banet: {result['sentence']}")


if __name__ == "__main__":
    main()
