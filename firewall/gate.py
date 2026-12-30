"""The single door every tool call goes through."""
from pathlib import Path

from .audit import AuditLog, summarise
from .policy import ALLOW, ASK


def deny(tool, args, reason):
    return False


class Gate:
    def __init__(self, policy, log_path, approve=deny):
        if Path(log_path).resolve().is_relative_to(policy.workspace):
            raise ValueError("audit log must be outside the workspace")
        self.policy, self.log, self.approve = policy, AuditLog(log_path), approve
        self.tainted = set()          # one Gate per agent session

    def check(self, tool, args):
        """Return (permitted, reason, normalised_args)."""
        d = self.policy.evaluate(tool, args, self.tainted)
        permitted = d.action == ALLOW
        if d.action == ASK:
            permitted = self.approve(tool, d.args, d.reason) is True
        self.log.write(tool=str(tool)[:100], args=summarise(d.args), verdict=d.action,
                       permitted=permitted, reason=d.reason)
        if permitted:
            self.tainted |= self.policy.taints(tool, d.args)
        return permitted, d.reason, d.args
