"""Exercise a local Cloud Policy Engine checkout with fresh synthetic audit data."""
import argparse
import json
import subprocess
import sys
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    parser.add_argument("--opa", default="opa")
    parser.add_argument("--out", type=Path, default=Path("output/integration"))
    args = parser.parse_args()
    sample = args.out / "sample"
    report = args.out / "policy"
    subprocess.run([sys.executable, str(Path(__file__).with_name("sample_run.py")), "--out", str(sample)], check=True)
    result = subprocess.run([
        sys.executable, str(args.engine / "scripts/evaluate.py"), str(sample / "inventory.json"),
        "--opa", args.opa, "--out", str(report),
    ], check=False)
    if result.returncode != 1:
        raise SystemExit(f"Expected policy failure (1), got {result.returncode}")
    data = json.loads((report / "report.json").read_text())
    expected = [
        ("RT_IAM_CONSOLE_WITHOUT_MFA", "example-admin", "HIGH"),
        ("RT_S3_PUBLIC_ACCESS_BLOCK", "example-public-uploads", "HIGH"),
        ("RT_S3_PUBLIC_ACL", "example-public-uploads", "HIGH"),
    ]
    actual = sorted((r["id"], r["resource"], r["severity"]) for r in data["findings"])
    if data["decision"] != "fail" or actual != expected:
        raise SystemExit(f"Unexpected policy result: {actual}")
    print("Verified all three expected runtime findings.")


if __name__ == "__main__":
    main()
