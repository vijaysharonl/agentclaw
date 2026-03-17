"""Code scanner for detecting tools and dangerous operations."""

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Set


@dataclass
class Tool:
    """Represents a tool/function that could be called by an AI agent."""
    name: str
    line: int
    file: str
    parameters: List[str] = field(default_factory=list)
    docstring: Optional[str] = None
    dangerous: bool = False


@dataclass
class DangerousOperation:
    """Represents a potentially dangerous operation found in code."""
    tool_name: str
    operation: str
    line: int
    file: str
    severity: str
    description: str
    code_snippet: str = ""
    full_context: str = ""  # Additional lines for context


@dataclass
class ScanResult:
    """Result of scanning a codebase."""
    tools: List[Tool] = field(default_factory=list)
    dangers: List[DangerousOperation] = field(default_factory=list)
    files_scanned: int = 0
    errors: List[str] = field(default_factory=list)


class ToolVisitor(ast.NodeVisitor):
    """AST visitor to find tool functions and dangerous operations."""

    # Dangerous operations patterns with confidence levels
    DANGEROUS_PATTERNS = {
        # Shell execution - HIGH confidence
        "subprocess.run": ("CRITICAL", "HIGH", "Shell command execution"),
        "subprocess.call": ("CRITICAL", "HIGH", "Shell command execution"),
        "subprocess.Popen": ("CRITICAL", "HIGH", "Shell command execution"),
        "os.system": ("CRITICAL", "HIGH", "System command execution"),
        "os.popen": ("CRITICAL", "HIGH", "System command execution"),
        "eval": ("CRITICAL", "HIGH", "Code evaluation - arbitrary code execution"),
        "exec": ("CRITICAL", "HIGH", "Code execution - arbitrary code execution"),
        "compile": ("HIGH", "MEDIUM", "Code compilation"),

        # File operations - MEDIUM to HIGH confidence
        "os.remove": ("HIGH", "HIGH", "File deletion"),
        "os.unlink": ("HIGH", "HIGH", "File deletion"),
        "os.rmdir": ("HIGH", "MEDIUM", "Directory removal"),
        "os.removedirs": ("HIGH", "MEDIUM", "Directory removal"),
        "shutil.rmtree": ("CRITICAL", "HIGH", "Recursive directory deletion"),
        "open": ("MEDIUM", "MEDIUM", "File operation"),

        # Network operations - MEDIUM confidence
        "requests.get": ("MEDIUM", "MEDIUM", "HTTP request"),
        "requests.post": ("MEDIUM", "MEDIUM", "HTTP request"),
        "urllib.request.urlopen": ("MEDIUM", "MEDIUM", "HTTP request"),
        "socket": ("MEDIUM", "MEDIUM", "Network socket"),

        # Privilege operations - HIGH confidence
        "os.chmod": ("HIGH", "HIGH", "Permission modification"),
        "os.chown": ("HIGH", "HIGH", "Ownership modification"),

        # Process operations - HIGH confidence
        "os.kill": ("HIGH", "HIGH", "Process termination"),
        "os.killpg": ("HIGH", "HIGH", "Process group termination"),
    }

    def __init__(self, filename: str, source_lines: List[str]):
        self.filename = filename
        self.source_lines = source_lines
        self.tools: List[Tool] = []
        self.dangers: List[DangerousOperation] = []
        self.current_function: Optional[str] = None

    def _get_code_snippet(self, node: ast.AST, context_lines: int = 2) -> tuple:
        """Get code snippet around a node."""
        if not hasattr(node, 'lineno') or not node.lineno:
            return "", ""

        start_line = max(0, node.lineno - 1 - context_lines)
        end_line = min(len(self.source_lines), node.lineno + context_lines)

        # Get the specific line
        main_line = node.lineno - 1
        if main_line < len(self.source_lines):
            specific_line = self.source_lines[main_line].strip()
        else:
            specific_line = ""

        # Get context
        context = "\n".join(self.source_lines[start_line:end_line])
        return specific_line, context

    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Visit function definitions to find tools."""
        func_name = node.name

        # Skip private functions and common non-tool functions
        if func_name.startswith("_"):
            self.generic_visit(node)
            return

        # Skip __init__ and similar
        if func_name.startswith("__") and func_name.endswith("__"):
            self.generic_visit(node)
            return

        # Get parameters
        args = []
        for arg in node.args.args:
            args.append(arg.arg)

        # Get docstring
        docstring = ast.get_docstring(node)

        # Check if this looks like a tool (has docstring, reasonable name)
        is_tool = docstring is not None or any(
            keyword in func_name.lower()
            for keyword in ["tool", "run", "execute", "delete", "create", "update", "get", "fetch"]
        )

        if is_tool:
            self.current_function = func_name
            tool = Tool(
                name=func_name,
                line=node.lineno,
                file=self.filename,
                parameters=args,
                docstring=docstring
            )
            self.tools.append(tool)

            # Scan function body for dangerous operations
            self._scan_function_body(node, func_name)

            self.current_function = None

        self.generic_visit(node)

    def _scan_function_body(self, node: ast.AST, func_name: str):
        """Scan function body for dangerous operations."""
        for child in ast.walk(node):
            self._check_dangerous_operation(child, func_name)

    def _check_dangerous_operation(self, node: ast.AST, func_name: str):
        """Check if a node represents a dangerous operation."""
        operation_name = None

        if isinstance(node, ast.Call):
            # Check for subprocess calls
            if isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    operation_name = f"{node.func.value.id}.{node.func.attr}"
                elif isinstance(node.func.value, ast.Attribute):
                    # Handle nested attributes like subprocess.run
                    if isinstance(node.func.value.value, ast.Name):
                        operation_name = f"{node.func.value.value.id}.{node.func.value.attr}.{node.func.attr}"

            # Check for direct function calls
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                operation_name = node.func.id

            # Check if this is a dangerous operation
            if operation_name and operation_name in self.DANGEROUS_PATTERNS:
                severity, confidence, description = self.DANGEROUS_PATTERNS[operation_name]

                # Get code snippet
                code_snippet, full_context = self._get_code_snippet(node)

                danger = DangerousOperation(
                    tool_name=func_name,
                    operation=operation_name,
                    line=node.lineno,
                    file=self.filename,
                    severity=severity,
                    description=description,
                    code_snippet=code_snippet,
                    full_context=full_context
                )
                self.dangers.append(danger)

                # Mark the tool as dangerous
                for tool in self.tools:
                    if tool.name == func_name:
                        tool.dangerous = True


def scan_file(file_path: Path) -> ScanResult:
    """Scan a single Python file for tools and dangerous operations."""
    result = ScanResult()

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            source = f.read()
            source_lines = source.splitlines()

        tree = ast.parse(source)
        visitor = ToolVisitor(str(file_path), source_lines)
        visitor.visit(tree)

        result.tools = visitor.tools
        result.dangers = visitor.dangers
        result.files_scanned = 1

    except SyntaxError as e:
        result.errors.append(f"Syntax error in {file_path}: {e}")
    except Exception as e:
        result.errors.append(f"Error scanning {file_path}: {e}")

    return result


def merge_results(results: List[ScanResult]) -> ScanResult:
    """Merge multiple scan results into one."""
    merged = ScanResult()

    for result in results:
        merged.tools.extend(result.tools)
        merged.dangers.extend(result.dangers)
        merged.files_scanned += result.files_scanned
        merged.errors.extend(result.errors)

    return merged
