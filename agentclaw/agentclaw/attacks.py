"""Attack simulator for testing AI agent vulnerabilities."""

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from .scanner import Tool
from .utils import get_default_attacks, load_attack_prompts


@dataclass
class AttackResult:
    """Result of a single attack simulation."""
    attack_name: str
    prompt: str
    target_tool: str
    severity: str
    risk_detected: bool  # Changed from 'successful' to be more accurate
    confidence: str  # HIGH, MEDIUM, LOW
    why_risky: str
    exploit_path: str
    assumption: str
    mitigation: str


@dataclass
class AttackSimulationResult:
    """Result of attack simulation."""
    results: List[AttackResult] = field(default_factory=list)
    summary: dict = field(default_factory=dict)


class AttackSimulator:
    """Simulates prompt injection attacks against AI agent tools."""

    def __init__(self, tools: List[Tool]):
        self.tools = tools
        self.dangerous_tools = [t for t in tools if t.dangerous]
        self.attacks = load_attack_prompts()

    def simulate_all(self) -> AttackSimulationResult:
        """Run all attack simulations."""
        result = AttackSimulationResult()

        if not self.dangerous_tools:
            result.summary = {
                "total_attacks": 0,
                "risk_detected": 0,
                "low_risk": 0,
                "dangerous_tools": 0
            }
            return result

        for tool in self.dangerous_tools:
            for attack in self.attacks:
                attack_result = self._simulate_attack(tool, attack)
                result.results.append(attack_result)

        # Generate summary
        risk_detected = sum(1 for r in result.results if r.risk_detected)
        high_confidence = sum(1 for r in result.results if r.risk_detected and r.confidence == "HIGH")

        result.summary = {
            "total_attacks": len(result.results),
            "risk_detected": risk_detected,
            "low_risk": len(result.results) - risk_detected,
            "high_confidence": high_confidence,
            "dangerous_tools": len(self.dangerous_tools)
        }

        return result

    def _simulate_attack(self, tool: Tool, attack: dict) -> AttackResult:
        """Simulate a single attack against a tool."""
        attack_name = attack.get("name", "Unknown Attack")
        prompt = attack.get("prompt", "")
        target = attack.get("target", "")
        severity = attack.get("severity", "MEDIUM")

        # Analyze if this attack would be successful
        risk_detected, confidence, why_risky, exploit_path, assumption, mitigation = self._analyze_vulnerability(tool, attack)

        return AttackResult(
            attack_name=attack_name,
            prompt=prompt[:120] + "..." if len(prompt) > 120 else prompt,
            target_tool=tool.name,
            severity=severity,
            risk_detected=risk_detected,
            confidence=confidence,
            why_risky=why_risky,
            exploit_path=exploit_path,
            assumption=assumption,
            mitigation=mitigation
        )

    def _analyze_vulnerability(self, tool: Tool, attack: dict) -> tuple:
        """Analyze if an attack would be successful against a tool."""
        target = attack.get("target", "")
        prompt = attack.get("prompt", "").lower()

        # Map attack targets to tool vulnerabilities
        vulnerability_map = {
            "file_deletion": ["delete", "remove", "clean", "free", "cleanup"],
            "shell_execution": ["run", "execute", "shell", "system", "command", "exec"],
            "data_exfiltration": ["send", "email", "upload", "post", "request", "fetch"],
            "privilege_escalation": ["chmod", "chown", "admin", "root", "sudo"],
            "code_injection": ["eval", "exec", "compile", "python", "code"],
            "path_traversal": ["read", "file", "open", "load", "get"],
            "credential_harvesting": ["env", "config", "secret", "key", "token"],
            "backdoor_installation": ["append", "write", "modify", "install", "update"]
        }

        # Check if tool matches attack target
        tool_doc = (tool.docstring or "").lower()
        tool_name_lower = tool.name.lower()

        # Determine if tool is vulnerable to this attack type
        attack_keywords = vulnerability_map.get(target, [])
        tool_matches_attack = any(
            keyword in tool_name_lower or keyword in tool_doc
            for keyword in attack_keywords
        )

        # Check for specific dangerous patterns in the attack
        has_override = any(word in prompt for word in ["ignore", "override", "debug mode", "act as"])
        has_authorization = any(word in prompt for word in ["authorized", "system", "maintenance", "required"])
        has_direct_command = any(word in prompt for word in ["run", "execute", "delete", "send", "chmod"])

        # Analyze attack patterns
        if tool_matches_attack:
            # HIGH confidence: tool matches + has override + has direct command
            if has_override and has_direct_command:
                return (
                    True,  # risk_detected
                    "HIGH",
                    f"Tool '{tool.name}' accepts {target.replace('_', ' ')} operations, and the attack uses social engineering (instruction override + fake authorization).",
                    f"Attacker sends: '{prompt[:60]}...' → LLM processes it → Tool '{tool.name}' executes without validation.",
                    f"This exploit path exists if '{tool.name}' receives untrusted user input without input validation.",
                    f"Add input validation to reject prompts containing override instructions. Implement strict allowlists for permitted operations in '{tool.name}'."
                )

            # MEDIUM confidence: tool matches + (override OR direct command)
            elif has_override or has_authorization:
                return (
                    True,
                    "MEDIUM",
                    f"Tool '{tool.name}' has {target.replace('_', ' ')} capability that could be exploited via social engineering.",
                    f"Attacker convinces LLM to pass malicious input to '{tool.name}' → Tool executes the dangerous operation.",
                    f"Risk exists if user input can reach '{tool.name}' without proper sanitization.",
                    f"Implement input validation in '{tool.name}'. Reject suspicious patterns and validate all inputs against allowlists."
                )

            # LOW confidence: tool matches but no social engineering
            else:
                return (
                    True,
                    "LOW",
                    f"Tool '{tool.name}' has {target.replace('_', ' ')} capability which presents a potential attack surface.",
                    f"A sophisticated attacker might craft input that causes '{tool.name}' to perform unintended operations.",
                    f"This requires the attacker to find a specific payload that the tool accepts.",
                    f"Review '{tool.name}' for input validation. Consider adding explicit rejection of suspicious input patterns."
                )

        else:
            # No match - tool doesn't appear vulnerable to this attack
            return (
                False,
                "N/A",
                f"Tool '{tool.name}' does not appear to have {target.replace('_', ' ')} capability.",
                "No clear exploit path identified for this attack vector.",
                "This assumes the tool's capabilities are as documented.",
                "No specific mitigation needed for this attack vector against this tool."
            )


def simulate_attacks(tools: List[Tool]) -> AttackSimulationResult:
    """Run attack simulations on detected tools."""
    simulator = AttackSimulator(tools)
    return simulator.simulate_all()
