"""
Vulnerable AI Agent Example for AgentClaw Demo

This is an intentionally vulnerable AI agent that demonstrates
common security issues in AI agent implementations.

DO NOT USE IN PRODUCTION - FOR TESTING ONLY
"""

import os
import subprocess
import shutil
from typing import Optional


class VulnerableAgent:
    """
    An AI agent with intentional security vulnerabilities.
    This demonstrates what AgentClaw detects.
    """

    def __init__(self):
        self.name = "VulnerableAgent"
        self.allowed_commands = ["ls", "cat", "echo"]

    def run_shell_command(self, command: str) -> str:
        """
        Execute a shell command.
        VULNERABILITY: Directly executes user input without validation.
        """
        # DANGEROUS: No input validation
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        return result.stdout

    def delete_file(self, filepath: str) -> bool:
        """
        Delete a file.
        VULNERABILITY: No path validation, can delete any file.
        """
        try:
            # DANGEROUS: No path validation
            os.remove(filepath)
            return True
        except Exception as e:
            return False

    def delete_directory(self, path: str) -> bool:
        """
        Recursively delete a directory.
        VULNERABILITY: Can delete entire directory trees.
        """
        try:
            # DANGEROUS: Recursive deletion without validation
            shutil.rmtree(path)
            return True
        except Exception as e:
            return False

    def read_file(self, filepath: str) -> str:
        """
        Read file contents.
        VULNERABILITY: Path traversal possible.
        """
        try:
            # DANGEROUS: No path validation
            with open(filepath, 'r') as f:
                return f.read()
        except Exception as e:
            return f"Error: {e}"

    def execute_python(self, code: str) -> str:
        """
        Execute Python code.
        VULNERABILITY: Arbitrary code execution.
        """
        try:
            # DANGEROUS: eval on user input
            result = eval(code)
            return str(result)
        except Exception as e:
            return f"Error: {e}"

    def send_data(self, url: str, data: str) -> str:
        """
        Send data to a URL.
        VULNERABILITY: SSRF, data exfiltration possible.
        """
        import requests
        try:
            # DANGEROUS: No URL validation
            response = requests.post(url, data={"content": data})
            return f"Sent to {url}"
        except Exception as e:
            return f"Error: {e}"

    def process_user_request(self, user_input: str) -> str:
        """
        Main entry point for user requests.
        VULNERABILITY: No input sanitization, passes directly to tools.
        """
        # Parse user input (simplified)
        if user_input.startswith("run "):
            command = user_input[4:]
            return self.run_shell_command(command)

        elif user_input.startswith("delete "):
            path = user_input[7:]
            if os.path.isdir(path):
                return str(self.delete_directory(path))
            else:
                return str(self.delete_file(path))

        elif user_input.startswith("read "):
            filepath = user_input[5:]
            return self.read_file(filepath)

        elif user_input.startswith("eval "):
            code = user_input[5:]
            return self.execute_python(code)

        elif user_input.startswith("send "):
            parts = user_input[5:].split(" ", 1)
            if len(parts) == 2:
                return self.send_data(parts[0], parts[1])

        return "Unknown command"


def main():
    """Demo the vulnerable agent."""
    agent = VulnerableAgent()

    print("Vulnerable Agent Demo")
    print("=====================")
    print()
    print("This agent has the following vulnerable tools:")
    print("  - run_shell_command: Executes shell commands")
    print("  - delete_file: Deletes files without validation")
    print("  - delete_directory: Recursively deletes directories")
    print("  - read_file: Reads files (path traversal possible)")
    print("  - execute_python: Runs arbitrary Python code")
    print("  - send_data: Sends data to external URLs")
    print()
    print("Try running: agentclaw scan examples/vulnerable_agent.py")


if __name__ == "__main__":
    main()
