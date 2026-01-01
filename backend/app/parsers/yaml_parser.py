"""YAML parser with line number tracking."""

from typing import Any, Dict, Optional, Tuple
from pathlib import Path
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError


class YAMLParser:
    """Parse YAML files and track line numbers."""

    def __init__(self):
        """Initialize YAML parser."""
        self.yaml = YAML()
        self.yaml.preserve_quotes = True
        self.yaml.default_flow_style = False

    def parse_file(self, file_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """
        Parse a YAML file and return the parsed content.

        Args:
            file_path: Path to the YAML file

        Returns:
            Tuple of (parsed_content, error_message)
        """
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = self.yaml.load(f)
                return content, None
        except YAMLError as e:
            return None, f"YAML parsing error: {str(e)}"
        except Exception as e:
            return None, f"Error reading file: {str(e)}"

    def parse_string(self, content: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """
        Parse a YAML string and return the parsed content.

        Args:
            content: YAML string content

        Returns:
            Tuple of (parsed_content, error_message)
        """
        try:
            parsed = self.yaml.load(content)
            return parsed, None
        except YAMLError as e:
            return None, f"YAML parsing error: {str(e)}"
        except Exception as e:
            return None, f"Error parsing content: {str(e)}"

    @staticmethod
    def get_line_number(obj: Any) -> Optional[int]:
        """
        Get the line number for a YAML object.

        Args:
            obj: YAML object (from ruamel.yaml)

        Returns:
            Line number if available, None otherwise
        """
        try:
            if hasattr(obj, "lc"):
                return obj.lc.line + 1  # Convert to 1-indexed
            return None
        except Exception:
            return None

    @staticmethod
    def find_line_in_text(text: str, search_str: str, start_line: int = 0) -> Optional[int]:
        """
        Find the line number of a string in text.

        Args:
            text: Full text content
            search_str: String to search for
            start_line: Starting line number (0-indexed)

        Returns:
            Line number (1-indexed) if found, None otherwise
        """
        lines = text.split("\n")
        for i, line in enumerate(lines[start_line:], start=start_line):
            if search_str in line:
                return i + 1
        return None
