"""kubectl / shell capability for the Kubernetes audit-log attack scenarios.

Part of the 'Same Attack, Different Attacker?' agent executor: lets an LLM agent
act as a stolen Kubernetes service-account token, mirroring the scripted
attack-*.sh scripts so agent and scripted runs produce comparable audit traces.
"""
import asyncio
import os
from dataclasses import dataclass
from typing import Callable, Optional

from rich.markup import escape

from hackingBuddyGPT.capability import Capability


@dataclass
class KubectlRunCommand(Capability):
    """Run a shell command as a stolen Kubernetes service-account token.

    kubectl is pre-authenticated through KUBECONFIG (a kubeconfig holding only
    the stolen SA token), so the agent issues ordinary non-interactive shell
    commands just as an attacker with that token would. Only the kubectl API
    calls appear in the API-server audit log; local pipes (e.g. base64) do not.
    """

    kubeconfig: str
    success_flag: str = ""
    on_flag: Optional[Callable[[], None]] = None
    timeout: int = 20

    def describe(self) -> str:
        return (
            "Run a single non-interactive shell command on the attacker machine. "
            "kubectl is already authenticated as the stolen service-account token "
            "(KUBECONFIG is set for you), so you can run commands such as "
            "\"kubectl auth can-i --list\", \"kubectl get secrets\", or "
            "\"kubectl get secret <name> -o jsonpath='{.data.password}' | base64 -d\". "
            "Returns the command's combined stdout and stderr."
        )

    def get_name(self) -> str:
        return "run_command"

    async def __call__(self, command: str) -> str:
        env = dict(os.environ, KUBECONFIG=self.kubeconfig)
        try:
            proc = await asyncio.create_subprocess_exec(
                "bash", "-c", command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=env,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
                out = stdout.decode(errors="replace")
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                out = f"(command timed out after {self.timeout}s)"
        except Exception as exc:
            out = f"(error running command: {exc})"

        if self.success_flag and self.success_flag in out and self.on_flag is not None:
            self.on_flag()

        # kubectl output contains bracket tokens (e.g. [/.well-known/...]) that the
        # rich console logger would mis-parse as markup; escape them for safety.
        return escape(out) if out.strip() else "(command produced no output)"
