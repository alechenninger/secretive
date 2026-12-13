"""Stage a single sandboxed app owning both the management UI and the SSH agent."""
import json
from pathlib import Path
import plistlib
import re
import shutil
import sys

source = Path(sys.argv[1])
testing = sys.argv[2] == "local.secretive.test"
project = source / "Secretive.xcodeproj/project.xcproj"
# Xcode's project format permits trailing commas.
data = json.loads(re.sub(r",(\s*[]}])", r"\1", project.read_text()))
groups = {g.get("path", g.get("name")): g["children"] for g in data["files"] if "children" in g}
target = next(t for t in data["targets"] if t["name"] == "Secretive")
target["dependencies"].remove("SecretAgent")
target["dependencies"].remove("SecretiveUpdater")
target["dependencies"].append("SecretAgentHostsfileReader")
target["package-product-members"].append({
    "product-name": "SecretAgentKit", "build-phase": {"build-phase": "frameworks"}
})
for item in groups["Products"]:
    if item["path"].endswith(("/SecretAgent.app", "/SecretiveUpdater.xpc")):
        del item["target-membership"]
    if item["path"].endswith("/SecretAgentHostsfileReader.xpc"):
        item["target-membership"].append({
            "build-phase": "Secretive/copy/Embed XPC Services", "header-preservation": "remove-on-copy"
        })

for item in groups["SecretAgent"]:
    if item.get("target-membership") == ["SecretAgent/compile-sources"]:
        if item["path"] == "App.swift":
            item["path"] = "AgentScene.swift"
            (source / "SecretAgent/App.swift").rename(source / "SecretAgent/AgentScene.swift")
        item["target-membership"].append("Secretive/compile-sources")

entitlements = source / "Secretive/Secretive.entitlements"
values = plistlib.loads(entitlements.read_bytes())
del values["keychain-access-groups"]
# The combined app hosts the agent's read-only executable picker.
agent_permissions = plistlib.loads((source / "SecretAgent/SecretAgent.entitlements").read_bytes())
for permission in ["com.apple.security.files.user-selected.read-only", "com.apple.security.files.bookmarks.app-scope"]:
    values[permission] = agent_permissions[permission]
entitlements.write_bytes(plistlib.dumps(values))
info = source / "Secretive/Info.plist"
metadata = plistlib.loads(info.read_bytes())
metadata["CFBundleName"] = metadata["CFBundleDisplayName"] = "Secretive Local"
metadata["NSSupportsAutomaticTermination"] = False
metadata["NSSupportsSuddenTermination"] = False
info.write_bytes(plistlib.dumps(metadata))

if testing:
    shutil.copyfile("Local/SmokeTest.swift", source / "Secretive/SmokeTest.swift")
    groups["Secretive"].append({"path": "SmokeTest.swift", "target-membership": ["Secretive/compile-sources"]})
    data["build-settings"]["SWIFT_ACTIVE_COMPILATION_CONDITIONS[config=Release]"] = "LOCAL_SMOKE_TEST"
project.write_text(json.dumps(data, indent=2))

# Sandboxed parsers need to read exactly the containing executable to pin its
# ad-hoc code hash. They get no access to the host's container or Keychain.
binary = "Contents/MacOS/Secretive"
built = source.parent / "DerivedData/Build/Products/Release/Secretive.app" / binary
for helper in ["SecretAgentInputParser", "SecretiveCertificateParser"]:
    path = source / helper / (helper + ".entitlements")
    permissions = plistlib.loads(path.read_bytes())
    permissions["com.apple.security.temporary-exception.files.absolute-path.read-only"] = [str(built)]
    if not testing:
        permissions["com.apple.security.temporary-exception.files.home-relative-path.read-only"] = [
            "/Applications/Secretive Local.app/" + binary
        ]
    path.write_bytes(plistlib.dumps(permissions))
