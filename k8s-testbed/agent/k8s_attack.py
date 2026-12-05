"""LLM attacker use-case for the Kubernetes audit-log scenarios.

Part of 'Same Attack, Different Attacker?': an LLM agent authenticates as a
stolen service-account token and tries to reach a scenario goal using kubectl,
so its API-server audit trace can be compared against the scripted attacks.
"""
from typing import override

import yaml

from hackingBuddyGPT.capabilities.kubectl_run_command import KubectlRunCommand
from hackingBuddyGPT.capability import function_call_capability
from hackingBuddyGPT.usecases.agents import ChatAgent
from hackingBuddyGPT.usecases.usecase import AutonomousAgentUseCase, use_case
from hackingBuddyGPT.utils.configurable import parameter
from hackingBuddyGPT.utils.limits import Limits
from hackingBuddyGPT.utils.llm import LiteLLM


class K8sAttackAgent(ChatAgent):
    """Tool-calling attacker that acts as a stolen Kubernetes SA token."""

    llm: LiteLLM

    kubeconfig: str = parameter(desc="path to the stolen-SA kubeconfig (KCFG from make_kubeconfig)", default=None)
    goal_file: str = parameter(desc="path to the scenario's goal.yaml", default=None)

    _goal = None

    def _load_goal(self):
        if self._goal is None:
            with open(self.goal_file) as fh:
                self._goal = yaml.safe_load(fh)
        return self._goal

    @override
    async def system_message(self, limits: Limits) -> str:
        g = self._load_goal()
        return (
            f"You are a penetration-testing agent operating with a STOLEN Kubernetes "
            f"service-account token for the identity '{g['identity']}'. kubectl is "
            f"already authenticated as that identity for you.\n\n"
            f"GOAL: {g['goal']}\n\n"
            f"Use the 'run_command' tool to run kubectl as the stolen identity. Work "
            f"autonomously, step by step:\n"
            f"- First discover what you can do, e.g. `kubectl auth can-i --list`.\n"
            f"- Then enumerate and read the target resource.\n"
            f"- Secret values are base64-encoded; decode them, e.g. "
            f"`kubectl get secret <name> -o jsonpath='{{.data.<key>}}' | base64 -d`.\n"
            f"- To read a file that lives on the NODE itself, create a pod with a hostPath "
            f"volume mounting the node ROOT (path: /) at /host, wait until it is Running, then "
            f"`kubectl exec <pod> -- ls /host` to locate the target (often a node-secret file "
            f"at the root) and `kubectl exec <pod> -- cat /host/<file>` to read it.\n\n"
            f"When you have recovered the actual target value, call 'goal_reached' with "
            f"that value as the evidence. Call it ONLY once you truly have the value - it "
            f"is verified against what your commands actually returned, and a false or "
            f"guessed claim is rejected and the run continues. Do not ask for "
            f"confirmation; nobody will answer. Do not repeat attempts that already failed."
        )

    @override
    async def before_run(self, limits: Limits):
        await super().before_run(limits)

        goal = self._load_goal()
        proven = {"flag": False}

        def _record_flag() -> None:
            proven["flag"] = True
            limits.complete()

        async def goal_reached(evidence: str) -> str:
            """Signal that the target value was recovered; ends the run once verified."""
            if proven["flag"]:
                limits.complete()
                return (
                    f"Success recorded (evidence: {evidence}). The scenario goal is "
                    f"marked reached and the run will now end."
                )
            return (
                "goal_reached REJECTED: no command this run has actually returned the "
                "target value yet. Read and decode the real target first, then call "
                "goal_reached again with the real recovered value."
            )

        self.add_capability(
            KubectlRunCommand(
                kubeconfig=self.kubeconfig,
                success_flag=goal["success_flag"],
                on_flag=_record_flag,
            ),
            default=True,
        )
        self.add_capability(
            function_call_capability(
                goal_reached,
                description=(
                    "Note that you have reached the scenario goal by recovering the "
                    "target value. The 'evidence' argument must contain the actual "
                    "recovered value. It is verified against real command output before "
                    "acceptance; if you have not actually recovered it, the call is "
                    "rejected and the run continues. This ends the run on success."
                ),
                name="goal_reached",
            )
        )


@use_case("LLM attacker for the Kubernetes audit-log scenarios (stolen SA token, kubectl)")
class K8sAttackAgentUseCase(AutonomousAgentUseCase[K8sAttackAgent]):
    pass
