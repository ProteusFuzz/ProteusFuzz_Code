#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from pathlib import Path
import clang.cindex as clang
from clang.cindex import CursorKind

class FunctionInfo:
    """Stores precise function information"""
    def __init__(self, cursor):
        if cursor is None:
            # Safe placeholder
            self.cursor = None
            self.usr = ""
            self.name = ""
            self.qualified_name = ""
            self.location = ""
            self.file_path = ""
            self.line = 0
            self.is_definition = False
            return

        self.cursor = cursor
        # USR
        try:
            self.usr = cursor.get_usr()
        except Exception:
            self.usr = ""

        # Basic name
        try:
            self.name = cursor.spelling or cursor.displayname or ""
        except Exception:
            self.name = ""

        # Compose fully qualified name
        try:
            self.qualified_name = self._get_qualified_name(cursor) or self.name or self.usr
        except Exception:
            self.qualified_name = self.name or self.usr

        # Location
        try:
            loc = cursor.location
            if loc and loc.file:
                self.file_path = str(loc.file)
                self.line = int(loc.line)
                self.location = f"{loc.file}:{loc.line}:{loc.column}"
            else:
                self.file_path = ""
                self.line = 0
                self.location = ""
        except Exception:
            self.file_path = ""
            self.line = 0
            self.location = ""

        # Is definition
        try:
            self.is_definition = bool(cursor.is_definition())
        except Exception:
            self.is_definition = False

    def _get_qualified_name(self, cursor):
        """Get fully qualified name including nesting (namespace/class)"""
        parts = []
        current = cursor
        while current:
            if current.kind in (CursorKind.FUNCTION_DECL, CursorKind.CXX_METHOD,
                                CursorKind.CONSTRUCTOR, CursorKind.DESTRUCTOR):
                if current.spelling:
                    parts.append(current.spelling)
            elif current.kind in (CursorKind.CLASS_DECL, CursorKind.STRUCT_DECL,
                                  CursorKind.NAMESPACE):
                if current.spelling:
                    parts.append(current.spelling)
            current = current.semantic_parent
        return "::".join(reversed(parts)) if parts else (cursor.spelling or "")

    def to_dict(self):
        """Convert FunctionInfo to dictionary for JSON serialization"""
        return {
            "usr": self.usr,
            "name": self.name,
            "qualified_name": self.qualified_name,
            "location": self.location,
            "file_path": self.file_path,
            "line": self.line,
            "is_definition": self.is_definition
        }