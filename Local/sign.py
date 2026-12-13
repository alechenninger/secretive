"""Exercise the real SSH agent socket with an ephemeral test key and OpenSSH."""
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile


def check_caller(tmp):
    # A copy outside the sandbox exercises the same access restrictions as
    # a Homebrew shell, even on machines without Homebrew installed.
    # Use a filename longer than the kernel's short process name.
    shell = Path(tmp, "Test Shell Helper (Plugin)")
    shutil.copy("/bin/bash", shell)
    subprocess.run(["/usr/bin/codesign", "--force", "-s", "-", shell], check=True)
    with subprocess.Popen([sys.argv[1], str(shell.resolve()), "check-caller"], stdout=subprocess.PIPE) as agent:
        try:
            if not select.select([agent.stdout], [], [], 20)[0]:
                raise TimeoutError("Test listener did not start")
            socket = agent.stdout.readline().decode().strip()
            if not socket.endswith("/local.secretive.test.Host/Data/socket.ssh"):
                raise ValueError("Expected a disposable socket")
            # Keep the shell alive while the listener traces ssh-add.
            client = subprocess.run([shell, "-c", "/usr/bin/ssh-add -l; exit $?"], env=dict(os.environ, SSH_AUTH_SOCK=socket),
                                    capture_output=True, timeout=20)
            if client.returncode < 0:
                raise RuntimeError(f"Test shell terminated by signal {-client.returncode}")
            if agent.wait(timeout=20):
                raise RuntimeError("Sandboxed caller verification failed\n" + agent.stdout.read().decode())
            print(agent.stdout.read().decode().strip())
        finally:
            agent.terminate()


with tempfile.TemporaryDirectory() as tmp:
    check_caller(tmp)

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
