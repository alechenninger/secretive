"""Exercise the real SSH agent socket with an ephemeral test key and OpenSSH."""
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as tmp, subprocess.Popen(
    [sys.argv[1], "serve"], stdout=subprocess.PIPE
) as agent:
    try:
        # The test app publishes the path and public key after binding its socket.
        if not select.select([agent.stdout], [], [], 20)[0]:
            raise TimeoutError("Test agent did not start")
        socket = agent.stdout.readline().decode().strip()
        key = agent.stdout.readline().decode().strip()
        if not socket.endswith("/local.secretive.test.Host/Data/socket.ssh") or not key.startswith("ecdsa-sha2-nistp384 "):
            raise ValueError("Expected the disposable P-384 test identity")
        public = Path(tmp, "test.pub")
        allowed = Path(tmp, "allowed_signers")
        public.write_text(key + "\n")
        allowed.write_text("test " + key + "\n")
        message = b"Secretive Local integration test\n"
        signature = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "sign", "-f", public, "-n", "git"],
            env=dict(os.environ, SSH_AUTH_SOCK=socket), input=message, capture_output=True, timeout=20
        )
        if signature.returncode:
            raise RuntimeError(signature.stderr.decode())
        sig = Path(tmp, "test.sig")
        sig.write_bytes(signature.stdout)
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "test", "-n", "git", "-s", sig],
            input=message, check=True, timeout=20
        )
    finally:
        agent.terminate()
