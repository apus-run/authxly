"""Print the root module's public contract, including fields and methods behind aliases."""
from pathlib import Path
import os
import re
import subprocess


# Use the workspace toolchain for consistent go doc formatting.
root = Path(__file__).resolve().parents[1]
goroot = subprocess.check_output(["go", "env", "GOROOT"], cwd=root, text=True).strip()


def doc(pkg):
    return subprocess.check_output(
        [Path(goroot) / "bin/go", "doc", "-all", pkg], cwd=root,
        env=dict(os.environ, GOWORK="off", GOROOT=goroot, GOTOOLCHAIN="local"), text=True)


def expand(text, package):
    # go doc prints only 'type Client = ledger.Client'. Keep the root's own
    # constructors and omit all implementation-only constructors and functions.
    source = doc("./internal/" + package)

    def resolve(match):
        name = match[1]
        declaration = re.search(rf"(?ms)^type {name} .*?(?=^(?:func|type|var|const) |\Z)", source)
        if not declaration:
            raise ValueError("missing definition for " + name)
        methods = re.findall(rf"(?ms)^func \((?:\w+ )?\*?{name}\) .*?(?=^(?:func|type|var|const) |\Z)", source)
        if declaration[0].count("{") != declaration[0].count("}"):
            raise ValueError("incomplete declaration for " + name)
        return declaration[0].rstrip() + "\n\n" + "".join(methods)

    return re.sub(rf"(?ms)^type (\w+) = {package}\.\1\n.*?(?=^(?:func|type|var|const) |\Z)", resolve, text)


if __name__ == "__main__":
    public = expand(expand(doc("."), "ledger"), "interaction")
    if re.search(r"^type (Ledger|ClientView)\b", public, re.M):
        raise ValueError("internal or retired type in the public package")
    for method in ("Error", "Unwrap"):
        if f"func (*Denial) {method}()" not in public:
            raise ValueError("missing denial method " + method)
    print(public, end="")
    for path in ("./resource", "./providertest", "./storetest", "./storage/kv", "./storage/memory"):
        print(f"\n=== {path} ===")
        print(doc(path), end="")
