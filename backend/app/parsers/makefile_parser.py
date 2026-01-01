"""Makefile parser for security analysis."""

from typing import List, Dict, Tuple
from pathlib import Path
import re


class MakefileParser:
    """Parse Makefile content for security analysis."""

    def __init__(self):
        """Initialize Makefile parser."""
        pass

    def parse_file(self, file_path: Path) -> Tuple[List[Dict], str]:
        """
        Parse a Makefile and extract targets and commands.

        Args:
            file_path: Path to the Makefile

        Returns:
            Tuple of (targets_list, full_content)
        """
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()

            targets = self.extract_targets(content)
            return targets, content
        except Exception as e:
            return [], f"# Error reading Makefile: {str(e)}"

    def extract_targets(self, content: str) -> List[Dict]:
        """
        Extract targets and their commands from Makefile content.

        Args:
            content: Makefile content

        Returns:
            List of target dictionaries with name, commands, and line numbers
        """
        targets = []
        lines = content.split("\n")
        current_target = None
        current_commands = []
        current_line = 0

        for i, line in enumerate(lines, 1):
            # Skip comments and empty lines
            if line.strip().startswith("#") or not line.strip():
                if current_target:
                    current_commands.append({"line": i, "command": line})
                continue

            # Check if this is a target definition (contains : but not in a command)
            if ":" in line and not line.startswith("\t") and not line.startswith(" "):
                # Save previous target if exists
                if current_target:
                    targets.append({
                        "name": current_target,
                        "line": current_line,
                        "commands": current_commands,
                    })

                # Start new target
                target_match = re.match(r"^([^:]+):", line)
                if target_match:
                    current_target = target_match.group(1).strip()
                    current_line = i
                    current_commands = []
            elif line.startswith("\t") or (line.startswith(" ") and current_target):
                # This is a command under the current target
                if current_target:
                    current_commands.append({"line": i, "command": line.strip()})

        # Don't forget the last target
        if current_target:
            targets.append({
                "name": current_target,
                "line": current_line,
                "commands": current_commands,
            })

        return targets

    @staticmethod
    def find_pattern_in_commands(
        targets: List[Dict], pattern: str, case_sensitive: bool = False
    ) -> List[Tuple[str, int, str]]:
        """
        Find a pattern in Makefile commands.

        Args:
            targets: List of target dictionaries
            pattern: Pattern to search for
            case_sensitive: Whether to perform case-sensitive search

        Returns:
            List of tuples (target_name, line_number, matching_command)
        """
        results = []
        flags = 0 if case_sensitive else re.IGNORECASE

        for target in targets:
            for cmd in target["commands"]:
                if re.search(pattern, cmd["command"], flags):
                    results.append((target["name"], cmd["line"], cmd["command"]))

        return results
