import glob
import os
import logging
from typing import List, Optional

import yara

logger = logging.getLogger(__name__)


class YaraScanner:
    def __init__(self, rules_directory: str) -> None:
        self.rules_directory = rules_directory
        self._rules = self._compile_rules(rules_directory)
        self._rule_count = len(self._get_rule_files(rules_directory))

    def _get_rule_files(self, directory: str) -> List[str]:
        files = []
        if os.path.isdir(directory):
            for path in glob.glob(os.path.join(directory, "**", "*.yar"), recursive=True):
                if os.path.isfile(path):
                    files.append(path)
        return files

    def _compile_rules(self, directory: str) -> Optional[yara.Rules]:
        file_map = {}
        rule_files = self._get_rule_files(directory)
        
        if not rule_files:
            logger.warning(f"No YARA rule files found in {directory}")
            return None

        for path in rule_files:
            name = os.path.basename(path)
            file_map[name] = path

        try:
            rules = yara.compile(filepaths=file_map)
            logger.info(f"Successfully compiled {len(file_map)} YARA rule files")
            return rules
        except yara.SyntaxError as e:
            logger.error(f"YARA syntax error: {e}")
            return None
        except Exception as e:
            logger.error(f"Error compiling YARA rules: {e}")
            return None

    def scan_file(self, path: str) -> List[str]:
        """Scan a file using YARA rules."""
        if not self._rules:
            return []
        if not os.path.isfile(path):
            return []
        try:
            matches = self._rules.match(filepath=path)
            return [m.rule for m in matches]
        except Exception as e:
            logger.warning(f"Error scanning file {path}: {e}")
            return []

    def scan_content(self, content: str, identifier: str = "content") -> List[str]:
        """Scan text content (HTML, JS, etc.) using YARA rules."""
        if not self._rules:
            return []
        if not content:
            return []
        try:
            matches = self._rules.match(data=content.encode('utf-8', errors='ignore'))
            return [m.rule for m in matches]
        except Exception as e:
            logger.warning(f"Error scanning content {identifier}: {e}")
            return []

    def get_rule_count(self) -> int:
        """Get the number of loaded rule files."""
        return self._rule_count
