#!/usr/bin/env python3
"""
logdiff - 比较两个日志文件的差异

功能：
- 比较两个日志文件，找出差异
- 支持正则表达式忽略动态部分（如时间戳、进程ID等）
- 彩色终端表格输出
- HTML 差异报告导出
"""

import argparse
import difflib
import hashlib
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple


FILE_SIZE_WARNING_THRESHOLD = 50 * 1024 * 1024  # 50MB
FILE_SIZE_HARD_LIMIT = 500 * 1024 * 1024         # 500MB


class DiffType(Enum):
    ONLY_A = "only_a"
    ONLY_B = "only_b"
    DIFFERENT = "different"
    UNCHANGED = "unchanged"


class OutputMode(Enum):
    SUMMARY = "summary"
    DETAILED = "detailed"
    UNIFIED = "unified"


@dataclass
class DiffLine:
    diff_type: DiffType
    line_a: Optional[str] = None
    line_b: Optional[str] = None
    line_num_a: Optional[int] = None
    line_num_b: Optional[int] = None
    normalized_a: Optional[str] = None
    normalized_b: Optional[str] = None


@dataclass
class FileMetadata:
    path: str
    absolute_path: str
    size: int
    modified_time: datetime
    line_count: int = 0

    def size_human(self) -> str:
        units = ['B', 'KB', 'MB', 'GB']
        size = self.size
        for unit in units:
            if size < 1024:
                return f"{size:.2f} {unit}"
            size /= 1024
        return f"{size:.2f} TB"


@dataclass
class DiffResult:
    lines: List[DiffLine] = field(default_factory=list)
    only_a_count: int = 0
    only_b_count: int = 0
    different_count: int = 0
    unchanged_count: int = 0
    file_a_meta: Optional[FileMetadata] = None
    file_b_meta: Optional[FileMetadata] = None
    compare_time: Optional[datetime] = None


@dataclass
class GroupStats:
    group_key: str
    lines_in_a: int = 0
    lines_in_b: int = 0
    only_a_count: int = 0
    only_b_count: int = 0
    different_count: int = 0
    unchanged_count: int = 0

    def total_diff(self) -> int:
        return self.only_a_count + self.only_b_count + self.different_count


@dataclass
class GroupedDiffResult:
    groups: Dict[str, GroupStats] = field(default_factory=dict)
    diff_lines: Dict[str, List[DiffLine]] = field(default_factory=dict)
    file_a_meta: Optional[FileMetadata] = None
    file_b_meta: Optional[FileMetadata] = None
    compare_time: Optional[datetime] = None
    group_by_pattern: str = ""

    def total_lines_a(self) -> int:
        return sum(g.lines_in_a for g in self.groups.values())

    def total_lines_b(self) -> int:
        return sum(g.lines_in_b for g in self.groups.values())

    def total_diffs(self) -> int:
        return sum(g.total_diff() for g in self.groups.values())


class PatternError(ValueError):
    def __init__(self, pattern: str, original_error: re.error):
        self.pattern = pattern
        self.original_error = original_error
        self.error_msg = self._format_error()
        super().__init__(self.error_msg)

    def _format_error(self) -> str:
        msg = [f"\n  正则表达式错误: {self.pattern!r}"]
        if hasattr(self.original_error, 'pos') and self.original_error.pos is not None:
            pos = self.original_error.pos
            msg.append(f"  错误位置: 第 {pos} 个字符")
            marker = " " * pos + "^"
            msg.append(f"  {self.pattern}")
            msg.append(f"  {marker}")
        
        error_str = str(self.original_error)
        if "unbalanced parenthesis" in error_str.lower():
            msg.append("  问题: 括号不配对")
            msg.append("  建议: 检查所有 '(' 是否有对应的 ')'")
        elif "unterminated" in error_str.lower():
            msg.append("  问题: 表达式未正确结束")
            msg.append("  建议: 检查引号和转义字符")
        elif "bad escape" in error_str.lower():
            msg.append("  问题: 无效的转义字符")
            msg.append("  建议: 使用原始字符串 r'...' 或双反斜杠 \\\\")
        elif "multiple repeat" in error_str.lower():
            msg.append("  问题: 重复操作符冲突")
            msg.append("  建议: 检查是否有连续的 *, +, ? 等操作符")
        else:
            msg.append(f"  详情: {error_str}")
        
        return "\n".join(msg)


class LogNormalizer:
    """日志行规范化器，用于忽略动态部分"""

    PREDEFINED_PATTERNS = {
        "timestamp": [
            r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:,\d{3})?",
            r"\[\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]",
            r"\d{2}:\d{2}:\d{2}(?:\.\d+)?",
        ],
        "pid": [
            r"\[\d+\]",
            r"\bpid\s*[:=]\s*\d+",
            r"\bprocess\s*[:=]\s*\d+",
        ],
        "uuid": [
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        ],
        "ip": [
            r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        ],
        "number": [
            r"\b\d+\b",
        ],
    }

    def __init__(self, patterns: Optional[List[str]] = None, ignore_case: bool = False):
        self.compiled_patterns: List[re.Pattern] = []
        self.ignore_case = ignore_case
        flags = re.IGNORECASE if ignore_case else 0

        if patterns:
            for pattern in patterns:
                if pattern in self.PREDEFINED_PATTERNS:
                    for p in self.PREDEFINED_PATTERNS[pattern]:
                        try:
                            self.compiled_patterns.append(re.compile(p, flags))
                        except re.error as e:
                            raise PatternError(p, e)
                else:
                    try:
                        self.compiled_patterns.append(re.compile(pattern, flags))
                    except re.error as e:
                        raise PatternError(pattern, e)

    def normalize(self, line: str) -> str:
        """将日志行规范化，移除动态部分"""
        for pattern in self.compiled_patterns:
            line = pattern.sub("[MASKED]", line)
        if self.ignore_case:
            line = line.lower()
        return line.strip()


class GroupExtractor:
    """分组提取器，用于从日志行中提取分组键"""

    PREDEFINED_GROUP_PATTERNS = {
        "ip": r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b",
        "ipv6": r"\b([0-9a-fA-F:]+:[0-9a-fA-F:.]+)\b",
        "url": r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d\.\d"',
        "path": r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+?)(?:\?\S*)?\s+HTTP/\d\.\d"',
        "method": r'"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP/\d\.\d"',
        "status": r'\s+(\d{3})\s+\d+',
        "user": r'\buser(?:name|_id|Id)?[=:]\s*(\S+)',
        "session": r'\bsess(?:ion)?_?id[=:]\s*(\S+)',
    }

    def __init__(self, pattern: str, ignore_case: bool = False):
        self.ignore_case = ignore_case
        self.pattern_name = pattern
        flags = re.IGNORECASE if ignore_case else 0
        
        if pattern in self.PREDEFINED_GROUP_PATTERNS:
            try:
                self.compiled_pattern = re.compile(self.PREDEFINED_GROUP_PATTERNS[pattern], flags)
            except re.error as e:
                raise PatternError(pattern, e, "分组模式")
        else:
            try:
                self.compiled_pattern = re.compile(pattern, flags)
            except re.error as e:
                raise PatternError(pattern, e, "分组模式")

    def extract(self, line: str) -> str:
        """从日志行中提取分组键"""
        match = self.compiled_pattern.search(line)
        if match:
            if match.groups():
                return match.group(1)
            return match.group(0)
        return "[UNMATCHED]"


class FileTooLargeError(Exception):
    def __init__(self, filepath: str, size: int, limit: int):
        self.filepath = filepath
        self.size = size
        self.limit = limit
        super().__init__(f"文件过大 {filepath}: {size / (1024*1024):.1f} MB (限制: {limit / (1024*1024):.0f} MB)")


class LogDiffer:
    """日志比较器"""

    def __init__(self, normalizer: Optional[LogNormalizer] = None):
        self.normalizer = normalizer or LogNormalizer()

    def _get_file_metadata(self, filepath: str) -> FileMetadata:
        path = Path(filepath)
        stat = path.stat()
        return FileMetadata(
            path=str(filepath),
            absolute_path=str(path.absolute()),
            size=stat.st_size,
            modified_time=datetime.fromtimestamp(stat.st_mtime),
        )

    def _check_file_size(self, filepath: str, metadata: FileMetadata):
        if metadata.size > FILE_SIZE_HARD_LIMIT:
            raise FileTooLargeError(filepath, metadata.size, FILE_SIZE_HARD_LIMIT)
        if metadata.size > FILE_SIZE_WARNING_THRESHOLD:
            print(f"\n警告: 文件较大 ({metadata.size_human()})，处理可能需要较长时间...", file=sys.stderr)

    def read_file_lines(self, filepath: str) -> Tuple[List[str], List[str], FileMetadata]:
        """
        读取日志文件，返回原始行和规范化行
        使用流式读取，适用于大文件
        """
        metadata = self._get_file_metadata(filepath)
        self._check_file_size(filepath, metadata)

        stripped_lines = []
        normalized_lines = []

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                for line_num, line in enumerate(f, 1):
                    stripped = line.rstrip("\n\r")
                    stripped_lines.append(stripped)
                    normalized_lines.append(self.normalizer.normalize(stripped))
                    if line_num % 10000 == 0:
                        print(f"  已读取 {line_num} 行...", end="\r", file=sys.stderr)
        except UnicodeDecodeError:
            stripped_lines = []
            normalized_lines = []
            with open(filepath, "r", encoding="latin-1") as f:
                for line_num, line in enumerate(f, 1):
                    stripped = line.rstrip("\n\r")
                    stripped_lines.append(stripped)
                    normalized_lines.append(self.normalizer.normalize(stripped))
                    if line_num % 10000 == 0:
                        print(f"  已读取 {line_num} 行...", end="\r", file=sys.stderr)

        metadata.line_count = len(stripped_lines)
        return stripped_lines, normalized_lines, metadata

    def compare(self, file_a: str, file_b: str) -> DiffResult:
        """比较两个日志文件"""
        print("\n正在读取文件 A...", file=sys.stderr)
        stripped_a, normalized_a, meta_a = self.read_file_lines(file_a)
        
        print("正在读取文件 B...", file=sys.stderr)
        stripped_b, normalized_b, meta_b = self.read_file_lines(file_b)

        result = DiffResult()
        result.file_a_meta = meta_a
        result.file_b_meta = meta_b
        result.compare_time = datetime.now()

        print("正在比较差异...", file=sys.stderr)
        matcher = difflib.SequenceMatcher(None, normalized_a, normalized_b)

        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                for k in range(i1, i2):
                    result.lines.append(DiffLine(
                        diff_type=DiffType.UNCHANGED,
                        line_a=stripped_a[k],
                        line_b=stripped_b[j1 + (k - i1)],
                        line_num_a=k + 1,
                        line_num_b=j1 + (k - i1) + 1,
                        normalized_a=normalized_a[k],
                        normalized_b=normalized_b[j1 + (k - i1)],
                    ))
                result.unchanged_count += (i2 - i1)
            elif tag == "delete":
                for k in range(i1, i2):
                    result.lines.append(DiffLine(
                        diff_type=DiffType.ONLY_A,
                        line_a=stripped_a[k],
                        line_num_a=k + 1,
                        normalized_a=normalized_a[k],
                    ))
                result.only_a_count += (i2 - i1)
            elif tag == "insert":
                for k in range(j1, j2):
                    result.lines.append(DiffLine(
                        diff_type=DiffType.ONLY_B,
                        line_b=stripped_b[k],
                        line_num_b=k + 1,
                        normalized_b=normalized_b[k],
                    ))
                result.only_b_count += (j2 - j1)
            elif tag == "replace":
                count_a = i2 - i1
                count_b = j2 - j1

                if count_a == count_b:
                    for k in range(count_a):
                        idx_a = i1 + k
                        idx_b = j1 + k
                        if normalized_a[idx_a] != normalized_b[idx_b]:
                            result.lines.append(DiffLine(
                                diff_type=DiffType.DIFFERENT,
                                line_a=stripped_a[idx_a],
                                line_b=stripped_b[idx_b],
                                line_num_a=idx_a + 1,
                                line_num_b=idx_b + 1,
                                normalized_a=normalized_a[idx_a],
                                normalized_b=normalized_b[idx_b],
                            ))
                            result.different_count += 1
                        else:
                            result.lines.append(DiffLine(
                                diff_type=DiffType.UNCHANGED,
                                line_a=stripped_a[idx_a],
                                line_b=stripped_b[idx_b],
                                line_num_a=idx_a + 1,
                                line_num_b=idx_b + 1,
                                normalized_a=normalized_a[idx_a],
                                normalized_b=normalized_b[idx_b],
                            ))
                            result.unchanged_count += 1
                else:
                    for k in range(i1, i2):
                        result.lines.append(DiffLine(
                            diff_type=DiffType.ONLY_A,
                            line_a=stripped_a[k],
                            line_num_a=k + 1,
                            normalized_a=normalized_a[k],
                        ))
                    result.only_a_count += count_a
                    for k in range(j1, j2):
                        result.lines.append(DiffLine(
                            diff_type=DiffType.ONLY_B,
                            line_b=stripped_b[k],
                            line_num_b=k + 1,
                            normalized_b=normalized_b[k],
                        ))
                    result.only_b_count += count_b

        return result

    def compare_grouped(self, file_a: str, file_b: str, group_extractor: GroupExtractor) -> GroupedDiffResult:
        """按分组比较两个日志文件"""
        print("\n正在读取文件 A 并分组...", file=sys.stderr)
        stripped_a, normalized_a, meta_a = self.read_file_lines(file_a)
        groups_a = self._group_lines(stripped_a, normalized_a, group_extractor, "A")
        
        print("正在读取文件 B 并分组...", file=sys.stderr)
        stripped_b, normalized_b, meta_b = self.read_file_lines(file_b)
        groups_b = self._group_lines(stripped_b, normalized_b, group_extractor, "B")

        result = GroupedDiffResult()
        result.file_a_meta = meta_a
        result.file_b_meta = meta_b
        result.compare_time = datetime.now()
        result.group_by_pattern = group_extractor.pattern_name

        all_group_keys = set(groups_a.keys()) | set(groups_b.keys())

        print("正在按分组比较差异...", file=sys.stderr)
        for group_key in sorted(all_group_keys):
            group_stats = GroupStats(group_key=group_key)
            
            lines_a = groups_a.get(group_key, [])
            lines_b = groups_b.get(group_key, [])
            
            group_stats.lines_in_a = len(lines_a)
            group_stats.lines_in_b = len(lines_b)

            raw_a = [line["raw"] for line in lines_a]
            raw_b = [line["raw"] for line in lines_b]
            norm_a = [line["normalized"] for line in lines_a]
            norm_b = [line["normalized"] for line in lines_b]
            nums_a = [line["line_num"] for line in lines_a]
            nums_b = [line["line_num"] for line in lines_b]

            diff_lines = self._compare_group_lines(
                raw_a, raw_b, norm_a, norm_b, nums_a, nums_b, group_stats
            )

            result.groups[group_key] = group_stats
            result.diff_lines[group_key] = diff_lines

        return result

    def _group_lines(self, raw_lines: List[str], normalized_lines: List[str],
                     extractor: GroupExtractor, source: str) -> Dict[str, List[dict]]:
        """将行按分组键分组"""
        groups: Dict[str, List[dict]] = {}
        
        for i, (raw, normalized) in enumerate(zip(raw_lines, normalized_lines)):
            group_key = extractor.extract(raw)
            if group_key not in groups:
                groups[group_key] = []
            groups[group_key].append({
                "raw": raw,
                "normalized": normalized,
                "line_num": i + 1,
            })
        
        return groups

    def _compare_group_lines(self, raw_a: List[str], raw_b: List[str],
                              norm_a: List[str], norm_b: List[str],
                              nums_a: List[int], nums_b: List[int],
                              stats: GroupStats) -> List[DiffLine]:
        """比较单个分组内的行"""
        diff_lines: List[DiffLine] = []
        
        if not raw_a:
            for i, raw in enumerate(raw_b):
                diff_lines.append(DiffLine(
                    diff_type=DiffType.ONLY_B,
                    line_b=raw,
                    line_num_b=nums_b[i],
                    normalized_b=norm_b[i],
                ))
                stats.only_b_count += 1
            return diff_lines

        if not raw_b:
            for i, raw in enumerate(raw_a):
                diff_lines.append(DiffLine(
                    diff_type=DiffType.ONLY_A,
                    line_a=raw,
                    line_num_a=nums_a[i],
                    normalized_a=norm_a[i],
                ))
                stats.only_a_count += 1
            return diff_lines

        matcher = difflib.SequenceMatcher(None, norm_a, norm_b)
        
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                for k in range(i1, i2):
                    diff_lines.append(DiffLine(
                        diff_type=DiffType.UNCHANGED,
                        line_a=raw_a[k],
                        line_b=raw_b[j1 + (k - i1)],
                        line_num_a=nums_a[k],
                        line_num_b=nums_b[j1 + (k - i1)],
                        normalized_a=norm_a[k],
                        normalized_b=norm_b[j1 + (k - i1)],
                    ))
                stats.unchanged_count += (i2 - i1)
            elif tag == "delete":
                for k in range(i1, i2):
                    diff_lines.append(DiffLine(
                        diff_type=DiffType.ONLY_A,
                        line_a=raw_a[k],
                        line_num_a=nums_a[k],
                        normalized_a=norm_a[k],
                    ))
                stats.only_a_count += (i2 - i1)
            elif tag == "insert":
                for k in range(j1, j2):
                    diff_lines.append(DiffLine(
                        diff_type=DiffType.ONLY_B,
                        line_b=raw_b[k],
                        line_num_b=nums_b[k],
                        normalized_b=norm_b[k],
                    ))
                stats.only_b_count += (j2 - j1)
            elif tag == "replace":
                count_a = i2 - i1
                count_b = j2 - j1

                if count_a == count_b:
                    for k in range(count_a):
                        idx_a = i1 + k
                        idx_b = j1 + k
                        if norm_a[idx_a] != norm_b[idx_b]:
                            diff_lines.append(DiffLine(
                                diff_type=DiffType.DIFFERENT,
                                line_a=raw_a[idx_a],
                                line_b=raw_b[idx_b],
                                line_num_a=nums_a[idx_a],
                                line_num_b=nums_b[idx_b],
                                normalized_a=norm_a[idx_a],
                                normalized_b=norm_b[idx_b],
                            ))
                            stats.different_count += 1
                        else:
                            diff_lines.append(DiffLine(
                                diff_type=DiffType.UNCHANGED,
                                line_a=raw_a[idx_a],
                                line_b=raw_b[idx_b],
                                line_num_a=nums_a[idx_a],
                                line_num_b=nums_b[idx_b],
                                normalized_a=norm_a[idx_a],
                                normalized_b=norm_b[idx_b],
                            ))
                            stats.unchanged_count += 1
                else:
                    for k in range(i1, i2):
                        diff_lines.append(DiffLine(
                            diff_type=DiffType.ONLY_A,
                            line_a=raw_a[k],
                            line_num_a=nums_a[k],
                            normalized_a=norm_a[k],
                        ))
                    stats.only_a_count += count_a
                    for k in range(j1, j2):
                        diff_lines.append(DiffLine(
                            diff_type=DiffType.ONLY_B,
                            line_b=raw_b[k],
                            line_num_b=nums_b[k],
                            normalized_b=norm_b[k],
                        ))
                    stats.only_b_count += count_b

        return diff_lines


class ColorOutput:
    """彩色终端输出"""

    COLORS = {
        "reset": "\033[0m",
        "bold": "\033[1m",
        "red": "\033[31m",
        "green": "\033[32m",
        "yellow": "\033[33m",
        "blue": "\033[34m",
        "cyan": "\033[36m",
        "bg_red": "\033[41m",
        "bg_green": "\033[42m",
        "bg_yellow": "\033[43m",
    }

    def __init__(self, use_color: bool = True):
        self.use_color = use_color

    def colorize(self, text: str, color: str) -> str:
        if not self.use_color:
            return text
        return f"{self.COLORS.get(color, '')}{text}{self.COLORS['reset']}"

    def truncate(self, text: str, max_len: int) -> str:
        if len(text) <= max_len:
            return text
        return text[:max_len - 3] + "..."


class ConsoleReporter:
    """终端报告生成器"""

    def __init__(self, use_color: bool = True):
        self.color_output = ColorOutput(use_color)

    def print_summary(self, result: DiffResult):
        """打印差异摘要"""
        c = self.color_output.colorize
        trunc = self.color_output.truncate

        total = result.only_a_count + result.only_b_count + result.different_count
        total_lines = result.only_a_count + result.only_b_count + result.different_count + result.unchanged_count

        print()
        print(c("=" * 80, "bold"))
        print(c("日志文件差异摘要", "bold"))
        print(c("=" * 80, "bold"))
        print()

        if result.compare_time:
            print(f"  比较时间: {result.compare_time.strftime('%Y-%m-%d %H:%M:%S')}")
        if result.file_a_meta:
            print(f"  文件 A: {trunc(result.file_a_meta.path, 60)}")
            print(f"    ({trunc(result.file_a_meta.absolute_path, 60)})")
            print(f"    大小: {result.file_a_meta.size_human()}, 行数: {result.file_a_meta.line_count}")
            print(f"    修改时间: {result.file_a_meta.modified_time.strftime('%Y-%m-%d %H:%M:%S')}")
        if result.file_b_meta:
            print(f"  文件 B: {trunc(result.file_b_meta.path, 60)}")
            print(f"    ({trunc(result.file_b_meta.absolute_path, 60)})")
            print(f"    大小: {result.file_b_meta.size_human()}, 行数: {result.file_b_meta.line_count}")
            print(f"    修改时间: {result.file_b_meta.modified_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print()
        print(f"  总行数: {total_lines}")
        print(f"  差异行数: {total}")
        print()
        print(f"    {c('仅在 A 中:', 'green')} {result.only_a_count} 行")
        print(f"    {c('仅在 B 中:', 'red')} {result.only_b_count} 行")
        print(f"    {c('内容不同:', 'yellow')} {result.different_count} 行")
        print(f"    {c('内容相同:', 'cyan')} {result.unchanged_count} 行")
        print()

    def print_diff(self, result: DiffResult, context_lines: int = 2, show_all: bool = False):
        """打印差异详情"""
        c = self.color_output.colorize
        trunc = self.color_output.truncate

        if not show_all and result.lines:
            display_lines = []
            for i, line in enumerate(result.lines):
                if line.diff_type != DiffType.UNCHANGED:
                    for j in range(max(0, i - context_lines), min(len(result.lines), i + context_lines + 1)):
                        if j not in [dl[0] for dl in display_lines]:
                            display_lines.append((j, result.lines[j]))
            display_lines.sort(key=lambda x: x[0])
        else:
            display_lines = [(i, line) for i, line in enumerate(result.lines)]

        print(c("-" * 80, "bold"))
        print(c("差异详情", "bold"))
        print(c("-" * 80, "bold"))
        print()

        if not display_lines:
            print(c("  无差异", "cyan"))
            print()
            return

        col_widths = {"num": 6, "marker": 2, "content": 60}
        header = (
            f"{c('行号', 'bold'):<{col_widths['num']}} "
            f"{c('标记', 'bold'):<{col_widths['marker']}} "
            f"{c('内容', 'bold')}"
        )
        print(header)
        print("-" * 80)

        last_idx = -1
        for idx, dl in display_lines:
            if last_idx >= 0 and idx > last_idx + 1:
                print(f"... 省略 {idx - last_idx - 1} 行 ...")

            if dl.diff_type == DiffType.ONLY_A:
                marker = c("+", "green")
                line_num = f"{dl.line_num_a:>4}A"
                content = trunc(dl.line_a or "", col_widths["content"])
                print(f"{line_num:<{col_widths['num']}} {marker:<{col_widths['marker']}} {c(content, 'green')}")
            elif dl.diff_type == DiffType.ONLY_B:
                marker = c("-", "red")
                line_num = f"{dl.line_num_b:>4}B"
                content = trunc(dl.line_b or "", col_widths["content"])
                print(f"{line_num:<{col_widths['num']}} {marker:<{col_widths['marker']}} {c(content, 'red')}")
            elif dl.diff_type == DiffType.DIFFERENT:
                marker_a = c("+", "green")
                marker_b = c("-", "red")
                line_num_a = f"{dl.line_num_a:>4}A"
                line_num_b = f"{dl.line_num_b:>4}B"
                content_a = trunc(dl.line_a or "", col_widths["content"])
                content_b = trunc(dl.line_b or "", col_widths["content"])
                print(f"{line_num_a:<{col_widths['num']}} {marker_a:<{col_widths['marker']}} {c(content_a, 'green')}")
                print(f"{line_num_b:<{col_widths['num']}} {marker_b:<{col_widths['marker']}} {c(content_b, 'red')}")
            elif dl.diff_type == DiffType.UNCHANGED:
                marker = c(" ", "cyan")
                line_num = f"{dl.line_num_a:>4}A"
                content = trunc(dl.line_a or "", col_widths["content"])
                print(f"{line_num:<{col_widths['num']}} {marker:<{col_widths['marker']}} {content}")

            last_idx = idx

        print()

    def print_unified(self, result: DiffResult, context_lines: int = 3):
        """打印 unified 格式（类似 git diff -u）"""
        c = self.color_output.colorize

        print()
        print(c("=" * 80, "bold"))
        print(c("统一格式差异 (Unified Diff)", "bold"))
        print(c("=" * 80, "bold"))
        print()

        if result.file_a_meta and result.file_b_meta:
            print(c(f"--- {result.file_a_meta.path}", "cyan"))
            print(c(f"+++ {result.file_b_meta.path}", "cyan"))
            print()

        hunks = self._build_unified_hunks(result.lines, context_lines)
        
        if not hunks:
            print(c("  无差异", "cyan"))
            print()
            return

        for hunk in hunks:
            print(c(f"@@ -{hunk['start_a']},{hunk['count_a']} +{hunk['start_b']},{hunk['count_b']} @@", "magenta"))
            for dl in hunk['lines']:
                if dl.diff_type == DiffType.ONLY_A:
                    print(c(f"- {dl.line_a}", "red"))
                elif dl.diff_type == DiffType.ONLY_B:
                    print(c(f"+ {dl.line_b}", "green"))
                elif dl.diff_type == DiffType.DIFFERENT:
                    print(c(f"- {dl.line_a}", "red"))
                    print(c(f"+ {dl.line_b}", "green"))
                elif dl.diff_type == DiffType.UNCHANGED:
                    print(f"  {dl.line_a}")
            print()

    def _build_unified_hunks(self, lines: List[DiffLine], context_lines: int) -> List[dict]:
        """构建 unified diff 块"""
        hunks = []
        diff_indices = [i for i, dl in enumerate(lines) if dl.diff_type != DiffType.UNCHANGED]
        
        if not diff_indices:
            return hunks

        current_hunk_start = None
        current_hunk_end = None

        for idx in diff_indices:
            if current_hunk_start is None:
                current_hunk_start = max(0, idx - context_lines)
                current_hunk_end = min(len(lines) - 1, idx + context_lines)
            else:
                if idx - context_lines <= current_hunk_end:
                    current_hunk_end = min(len(lines) - 1, idx + context_lines)
                else:
                    hunks.append(self._make_hunk(lines, current_hunk_start, current_hunk_end))
                    current_hunk_start = max(0, idx - context_lines)
                    current_hunk_end = min(len(lines) - 1, idx + context_lines)

        if current_hunk_start is not None:
            hunks.append(self._make_hunk(lines, current_hunk_start, current_hunk_end))

        return hunks

    def _make_hunk(self, lines: List[DiffLine], start: int, end: int) -> dict:
        hunk_lines = lines[start:end + 1]
        
        start_a = None
        start_b = None
        count_a = 0
        count_b = 0

        for dl in hunk_lines:
            if dl.diff_type in (DiffType.UNCHANGED, DiffType.ONLY_A, DiffType.DIFFERENT):
                if start_a is None and dl.line_num_a:
                    start_a = dl.line_num_a
                count_a += 1
            if dl.diff_type in (DiffType.UNCHANGED, DiffType.ONLY_B, DiffType.DIFFERENT):
                if start_b is None and dl.line_num_b:
                    start_b = dl.line_num_b
                count_b += 1

        return {
            "start_a": start_a or 1,
            "count_a": count_a,
            "start_b": start_b or 1,
            "count_b": count_b,
            "lines": hunk_lines,
        }

    def print_grouped_summary(self, result: GroupedDiffResult):
        """打印分组比较摘要"""
        c = self.color_output.colorize
        trunc = self.color_output.truncate

        print()
        print(c("=" * 80, "bold"))
        print(c("分组比较摘要", "bold"))
        print(c("=" * 80, "bold"))
        print()

        print(f"  分组模式: {c(result.group_by_pattern, 'cyan')}")
        print(f"  比较时间: {result.compare_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print()

        if result.file_a_meta:
            print(f"  文件 A: {trunc(result.file_a_meta.path, 50)} ({result.total_lines_a()} 行)")
        if result.file_b_meta:
            print(f"  文件 B: {trunc(result.file_b_meta.path, 50)} ({result.total_lines_b()} 行)")
        print()

        print(c("-" * 80, "bold"))
        header = (
            f"{c('分组键', 'bold'):<40} "
            f"{c('A行数', 'bold'):>8} "
            f"{c('B行数', 'bold'):>8} "
            f"{c('仅A', 'bold'):>8} "
            f"{c('仅B', 'bold'):>8} "
            f"{c('不同', 'bold'):>8} "
            f"{c('差异', 'bold'):>8}"
        )
        print(header)
        print(c("-" * 80, "bold"))

        sorted_groups = sorted(
            result.groups.values(),
            key=lambda g: g.total_diff(),
            reverse=True
        )

        for stats in sorted_groups:
            diff_count = stats.total_diff()
            group_key = trunc(stats.group_key, 38)
            
            if diff_count > 0:
                line = (
                    f"{group_key:<40} "
                    f"{stats.lines_in_a:>8} "
                    f"{stats.lines_in_b:>8} "
                    f"{c(str(stats.only_a_count), 'green'):>8} "
                    f"{c(str(stats.only_b_count), 'red'):>8} "
                    f"{c(str(stats.different_count), 'yellow'):>8} "
                    f"{c(str(diff_count), 'bold'):>8}"
                )
            else:
                line = (
                    f"{group_key:<40} "
                    f"{stats.lines_in_a:>8} "
                    f"{stats.lines_in_b:>8} "
                    f"{stats.only_a_count:>8} "
                    f"{stats.only_b_count:>8} "
                    f"{stats.different_count:>8} "
                    f"{c(str(diff_count), 'cyan'):>8}"
                )
            print(line)

        print(c("-" * 80, "bold"))
        print(f"  总分组数: {len(result.groups)}")
        print(f"  总差异数: {c(str(result.total_diffs()), 'bold')}")
        print()

    def print_grouped_detailed(self, result: GroupedDiffResult, context_lines: int = 2, 
                                 show_all: bool = False, show_diffs_only: bool = True):
        """打印分组详细差异"""
        c = self.color_output.colorize
        trunc = self.color_output.truncate

        sorted_groups = sorted(
            [(k, result.groups[k], result.diff_lines[k]) for k in result.groups.keys()],
            key=lambda x: x[1].total_diff(),
            reverse=True
        )

        for group_key, stats, diff_lines in sorted_groups:
            if show_diffs_only and stats.total_diff() == 0:
                continue

            print(c("=" * 80, "bold"))
            header = f"分组: {group_key}"
            if stats.total_diff() > 0:
                print(c(f"{header} (差异: {stats.total_diff()})", "bold"))
            else:
                print(c(f"{header} (无差异)", "cyan"))
            print(c("=" * 80, "bold"))
            print()

            if not show_all and diff_lines:
                display_indices = set()
                for i, line in enumerate(diff_lines):
                    if line.diff_type != DiffType.UNCHANGED:
                        for j in range(max(0, i - context_lines), 
                                       min(len(diff_lines), i + context_lines + 1)):
                            display_indices.add(j)
                display_list = [(i, diff_lines[i]) for i in sorted(display_indices)]
            else:
                display_list = [(i, dl) for i, dl in enumerate(diff_lines)]

            if not display_list:
                print(c("  无差异", "cyan"))
                print()
                continue

            col_widths = {"num": 6, "marker": 2, "content": 60}
            print(f"  行数统计: A={stats.lines_in_a}, B={stats.lines_in_b}, "
                  f"仅A={stats.only_a_count}, 仅B={stats.only_b_count}, 不同={stats.different_count}")
            print()

            last_idx = -1
            for idx, dl in display_list:
                if last_idx >= 0 and idx > last_idx + 1:
                    print(f"... 省略 {idx - last_idx - 1} 行 ...")

                if dl.diff_type == DiffType.ONLY_A:
                    marker = c("+", "green")
                    line_num = f"{dl.line_num_a:>4}A"
                    content = trunc(dl.line_a or "", col_widths["content"])
                    print(f"  {line_num:<{col_widths['num']}} {marker:<{col_widths['marker']}} {c(content, 'green')}")
                elif dl.diff_type == DiffType.ONLY_B:
                    marker = c("-", "red")
                    line_num = f"{dl.line_num_b:>4}B"
                    content = trunc(dl.line_b or "", col_widths["content"])
                    print(f"  {line_num:<{col_widths['num']}} {marker:<{col_widths['marker']}} {c(content, 'red')}")
                elif dl.diff_type == DiffType.DIFFERENT:
                    marker_a = c("+", "green")
                    marker_b = c("-", "red")
                    line_num_a = f"{dl.line_num_a:>4}A"
                    line_num_b = f"{dl.line_num_b:>4}B"
                    content_a = trunc(dl.line_a or "", col_widths["content"])
                    content_b = trunc(dl.line_b or "", col_widths["content"])
                    print(f"  {line_num_a:<{col_widths['num']}} {marker_a:<{col_widths['marker']}} {c(content_a, 'green')}")
                    print(f"  {line_num_b:<{col_widths['num']}} {marker_b:<{col_widths['marker']}} {c(content_b, 'red')}")
                elif dl.diff_type == DiffType.UNCHANGED:
                    marker = c(" ", "cyan")
                    line_num = f"{dl.line_num_a:>4}A"
                    content = trunc(dl.line_a or "", col_widths["content"])
                    print(f"  {line_num:<{col_widths['num']}} {marker:<{col_widths['marker']}} {content}")

                last_idx = idx

            print()


class HtmlReporter:
    """HTML 报告生成器"""

    HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>日志差异报告</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Consolas', 'Monaco', 'Courier New', monospace; background: #1e1e1e; color: #d4d4d4; line-height: 1.5; }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        h1 { color: #569cd6; border-bottom: 2px solid #569cd6; padding-bottom: 10px; margin-bottom: 20px; }
        .report-info { background: #2d2d30; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
        .report-info h2 { color: #569cd6; margin-bottom: 15px; font-size: 1.1em; }
        .report-info .info-item { margin: 8px 0; font-size: 0.9em; }
        .report-info .info-label { color: #808080; display: inline-block; width: 100px; }
        .report-info .info-value { color: #ce9178; word-break: break-all; }
        .files-compare { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 15px; }
        .file-card { background: #3c3c3c; border-radius: 6px; padding: 15px; }
        .file-card.file-a { border-left: 4px solid #4ec9b0; }
        .file-card.file-b { border-left: 4px solid #f48771; }
        .file-card h3 { color: #dcdcaa; margin-bottom: 10px; font-size: 1em; }
        .file-card .file-path { color: #ce9178; word-break: break-all; font-size: 0.9em; margin-bottom: 8px; }
        .file-card .file-meta { color: #808080; font-size: 0.85em; }
        .file-card .file-meta span { margin-right: 15px; }
        .summary { background: #2d2d30; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
        .summary h2 { color: #569cd6; margin-bottom: 15px; }
        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }
        .stat { background: #3c3c3c; padding: 15px; border-radius: 6px; text-align: center; }
        .stat .label { font-size: 0.9em; color: #808080; margin-bottom: 5px; }
        .stat .value { font-size: 1.8em; font-weight: bold; }
        .stat.only-a .value { color: #4ec9b0; }
        .stat.only-b .value { color: #f48771; }
        .stat.different .value { color: #dcdcaa; }
        .stat.unchanged .value { color: #569cd6; }
        .diff-table { width: 100%; border-collapse: collapse; background: #1e1e1e; }
        .diff-table th { background: #2d2d30; color: #569cd6; padding: 12px; text-align: left; border-bottom: 2px solid #569cd6; position: sticky; top: 0; }
        .diff-table td { padding: 8px 12px; border-bottom: 1px solid #3c3c3c; vertical-align: top; white-space: pre-wrap; word-break: break-all; }
        .line-num { color: #808080; width: 60px; text-align: right; }
        .marker { width: 30px; text-align: center; font-weight: bold; }
        .content { font-size: 13px; }
        .only-a { background: rgba(78, 201, 176, 0.15); }
        .only-a .marker { color: #4ec9b0; }
        .only-b { background: rgba(244, 135, 113, 0.15); }
        .only-b .marker { color: #f48771; }
        .different { background: rgba(220, 220, 170, 0.15); }
        .different .marker { color: #dcdcaa; }
        .unchanged { background: rgba(86, 156, 214, 0.05); }
        .unchanged .marker { color: #808080; }
        .ellipsis { text-align: center; color: #808080; font-style: italic; }
        .ellipsis td { padding: 15px; }
        .legend { display: flex; gap: 20px; margin-top: 15px; }
        .legend-item { display: flex; align-items: center; gap: 8px; }
        .legend-color { width: 20px; height: 20px; border-radius: 3px; }
        .legend-color.only-a { background: rgba(78, 201, 176, 0.3); }
        .legend-color.only-b { background: rgba(244, 135, 113, 0.3); }
        .legend-color.different { background: rgba(220, 220, 170, 0.3); }
    </style>
</head>
<body>
    <div class="container">
        <h1>日志差异报告</h1>
        
        <div class="report-info">
            <h2>报告信息</h2>
            <div class="info-item"><span class="info-label">生成时间:</span><span class="info-value">{{compare_time}}</span></div>
            <div class="info-item"><span class="info-label">工具版本:</span><span class="info-value">logdiff 1.1</span></div>
            
            <div class="files-compare">
                <div class="file-card file-a">
                    <h3>文件 A (基准)</h3>
                    <div class="file-path">{{file_a_name}}</div>
                    <div class="file-path">{{file_a_path}}</div>
                    <div class="file-meta">
                        <span>大小: {{file_a_size}}</span>
                        <span>行数: {{file_a_lines}}</span>
                        <span>修改时间: {{file_a_modified}}</span>
                    </div>
                </div>
                <div class="file-card file-b">
                    <h3>文件 B (比较)</h3>
                    <div class="file-path">{{file_b_name}}</div>
                    <div class="file-path">{{file_b_path}}</div>
                    <div class="file-meta">
                        <span>大小: {{file_b_size}}</span>
                        <span>行数: {{file_b_lines}}</span>
                        <span>修改时间: {{file_b_modified}}</span>
                    </div>
                </div>
            </div>
        </div>

        <div class="summary">
            <h2>差异摘要</h2>
            <div class="summary-grid">
                <div class="stat only-a">
                    <div class="label">仅在 A 中</div>
                    <div class="value">{{only_a_count}}</div>
                </div>
                <div class="stat only-b">
                    <div class="label">仅在 B 中</div>
                    <div class="value">{{only_b_count}}</div>
                </div>
                <div class="stat different">
                    <div class="label">内容不同</div>
                    <div class="value">{{different_count}}</div>
                </div>
                <div class="stat unchanged">
                    <div class="label">内容相同</div>
                    <div class="value">{{unchanged_count}}</div>
                </div>
            </div>
            <div class="legend">
                <div class="legend-item"><div class="legend-color only-a"></div><span>仅在 A 中出现</span></div>
                <div class="legend-item"><div class="legend-color only-b"></div><span>仅在 B 中出现</span></div>
                <div class="legend-item"><div class="legend-color different"></div><span>内容不同</span></div>
            </div>
        </div>

        <table class="diff-table">
            <thead>
                <tr>
                    <th>行号</th>
                    <th></th>
                    <th>内容</th>
                </tr>
            </thead>
            <tbody>
{{diff_rows}}
            </tbody>
        </table>
    </div>
</body>
</html>
"""

    @staticmethod
    def escape_html(text: str) -> str:
        return (text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&#039;"))

    def generate(self, result: DiffResult, context_lines: int = 2, show_all: bool = False) -> str:
        """生成 HTML 报告"""
        rows_html = self._generate_rows(result, context_lines, show_all)

        html = self.HTML_TEMPLATE
        
        if result.compare_time:
            html = html.replace("{{compare_time}}", self.escape_html(result.compare_time.strftime('%Y-%m-%d %H:%M:%S')))
        else:
            html = html.replace("{{compare_time}}", "未知")
        
        if result.file_a_meta:
            html = html.replace("{{file_a_name}}", self.escape_html(result.file_a_meta.path))
            html = html.replace("{{file_a_path}}", self.escape_html(result.file_a_meta.absolute_path))
            html = html.replace("{{file_a_size}}", self.escape_html(result.file_a_meta.size_human()))
            html = html.replace("{{file_a_lines}}", str(result.file_a_meta.line_count))
            html = html.replace("{{file_a_modified}}", self.escape_html(result.file_a_meta.modified_time.strftime('%Y-%m-%d %H:%M:%S')))
        else:
            html = html.replace("{{file_a_name}}", "未知")
            html = html.replace("{{file_a_path}}", "未知")
            html = html.replace("{{file_a_size}}", "未知")
            html = html.replace("{{file_a_lines}}", "0")
            html = html.replace("{{file_a_modified}}", "未知")
        
        if result.file_b_meta:
            html = html.replace("{{file_b_name}}", self.escape_html(result.file_b_meta.path))
            html = html.replace("{{file_b_path}}", self.escape_html(result.file_b_meta.absolute_path))
            html = html.replace("{{file_b_size}}", self.escape_html(result.file_b_meta.size_human()))
            html = html.replace("{{file_b_lines}}", str(result.file_b_meta.line_count))
            html = html.replace("{{file_b_modified}}", self.escape_html(result.file_b_meta.modified_time.strftime('%Y-%m-%d %H:%M:%S')))
        else:
            html = html.replace("{{file_b_name}}", "未知")
            html = html.replace("{{file_b_path}}", "未知")
            html = html.replace("{{file_b_size}}", "未知")
            html = html.replace("{{file_b_lines}}", "0")
            html = html.replace("{{file_b_modified}}", "未知")
        
        html = html.replace("{{only_a_count}}", str(result.only_a_count))
        html = html.replace("{{only_b_count}}", str(result.only_b_count))
        html = html.replace("{{different_count}}", str(result.different_count))
        html = html.replace("{{unchanged_count}}", str(result.unchanged_count))
        html = html.replace("{{diff_rows}}", rows_html)

        return html

    def _generate_rows(self, result: DiffResult, context_lines: int, 
                       show_all: bool) -> str:
        """生成差异行 HTML"""
        if not show_all and result.lines:
            display_indices = set()
            for i, line in enumerate(result.lines):
                if line.diff_type != DiffType.UNCHANGED:
                    for j in range(max(0, i - context_lines), 
                                   min(len(result.lines), i + context_lines + 1)):
                        display_indices.add(j)
            display_lines = [(i, result.lines[i]) for i in sorted(display_indices)]
        else:
            display_lines = [(i, line) for i, line in enumerate(result.lines)]

        if not display_lines:
            return self._row_ellipsis("无差异")

        rows = []
        last_idx = -1

        for idx, dl in display_lines:
            if last_idx >= 0 and idx > last_idx + 1:
                rows.append(self._row_ellipsis(f"省略 {idx - last_idx - 1} 行"))

            if dl.diff_type == DiffType.ONLY_A:
                rows.append(self._row_only_a(dl))
            elif dl.diff_type == DiffType.ONLY_B:
                rows.append(self._row_only_b(dl))
            elif dl.diff_type == DiffType.DIFFERENT:
                rows.append(self._row_different(dl))
            elif dl.diff_type == DiffType.UNCHANGED:
                rows.append(self._row_unchanged(dl))

            last_idx = idx

        return "\n".join(rows)

    def _row_only_a(self, dl: DiffLine) -> str:
        line_num = dl.line_num_a or "-"
        content = self.escape_html(dl.line_a or "")
        return (
            f'                <tr class="only-a">\n'
            f'                    <td class="line-num">{line_num}A</td>\n'
            f'                    <td class="marker">+</td>\n'
            f'                    <td class="content">{content}</td>\n'
            f'                </tr>'
        )

    def _row_only_b(self, dl: DiffLine) -> str:
        line_num = dl.line_num_b or "-"
        content = self.escape_html(dl.line_b or "")
        return (
            f'                <tr class="only-b">\n'
            f'                    <td class="line-num">{line_num}B</td>\n'
            f'                    <td class="marker">-</td>\n'
            f'                    <td class="content">{content}</td>\n'
            f'                </tr>'
        )

    def _row_different(self, dl: DiffLine) -> str:
        line_num_a = dl.line_num_a or "-"
        line_num_b = dl.line_num_b or "-"
        content_a = self.escape_html(dl.line_a or "")
        content_b = self.escape_html(dl.line_b or "")
        return (
            f'                <tr class="different">\n'
            f'                    <td class="line-num">{line_num_a}A</td>\n'
            f'                    <td class="marker">+</td>\n'
            f'                    <td class="content">{content_a}</td>\n'
            f'                </tr>\n'
            f'                <tr class="different">\n'
            f'                    <td class="line-num">{line_num_b}B</td>\n'
            f'                    <td class="marker">-</td>\n'
            f'                    <td class="content">{content_b}</td>\n'
            f'                </tr>'
        )

    def _row_unchanged(self, dl: DiffLine) -> str:
        line_num = dl.line_num_a or "-"
        content = self.escape_html(dl.line_a or "")
        return (
            f'                <tr class="unchanged">\n'
            f'                    <td class="line-num">{line_num}A</td>\n'
            f'                    <td class="marker"> </td>\n'
            f'                    <td class="content">{content}</td>\n'
            f'                </tr>'
        )

    def _row_ellipsis(self, text: str) -> str:
        return (
            f'                <tr class="ellipsis">\n'
            f'                    <td colspan="3">{text}</td>\n'
            f'                </tr>'
        )

    def generate_grouped(self, result: GroupedDiffResult, context_lines: int = 2, 
                          show_all: bool = False, show_diffs_only: bool = True) -> str:
        """生成分组 HTML 报告"""
        html = self.HTML_TEMPLATE
        
        if result.compare_time:
            html = html.replace("{{compare_time}}", self.escape_html(result.compare_time.strftime('%Y-%m-%d %H:%M:%S')))
        else:
            html = html.replace("{{compare_time}}", "未知")
        
        group_info = f'<div class="info-item"><span class="info-label">分组模式:</span><span class="info-value">{self.escape_html(result.group_by_pattern)}</span></div>'
        html = html.replace("{{group_by_info}}", group_info)
        
        if result.file_a_meta:
            html = html.replace("{{file_a_name}}", self.escape_html(result.file_a_meta.path))
            html = html.replace("{{file_a_path}}", self.escape_html(result.file_a_meta.absolute_path))
            html = html.replace("{{file_a_size}}", self.escape_html(result.file_a_meta.size_human()))
            html = html.replace("{{file_a_lines}}", str(result.total_lines_a()))
            html = html.replace("{{file_a_modified}}", self.escape_html(result.file_a_meta.modified_time.strftime('%Y-%m-%d %H:%M:%S')))
        
        if result.file_b_meta:
            html = html.replace("{{file_b_name}}", self.escape_html(result.file_b_meta.path))
            html = html.replace("{{file_b_path}}", self.escape_html(result.file_b_meta.absolute_path))
            html = html.replace("{{file_b_size}}", self.escape_html(result.file_b_meta.size_human()))
            html = html.replace("{{file_b_lines}}", str(result.total_lines_b()))
            html = html.replace("{{file_b_modified}}", self.escape_html(result.file_b_meta.modified_time.strftime('%Y-%m-%d %H:%M:%S')))
        
        total_only_a = sum(g.only_a_count for g in result.groups.values())
        total_only_b = sum(g.only_b_count for g in result.groups.values())
        total_diff = sum(g.different_count for g in result.groups.values())
        total_unchanged = sum(g.unchanged_count for g in result.groups.values())
        
        html = html.replace("{{only_a_count}}", str(total_only_a))
        html = html.replace("{{only_b_count}}", str(total_only_b))
        html = html.replace("{{different_count}}", str(total_diff))
        html = html.replace("{{unchanged_count}}", str(total_unchanged))
        
        content = self._generate_grouped_content(result, context_lines, show_all, show_diffs_only)
        html = html.replace("{{content}}", content)

        return html

    def _generate_grouped_content(self, result: GroupedDiffResult, context_lines: int,
                                    show_all: bool, show_diffs_only: bool) -> str:
        """生成分组内容"""
        sections = []
        
        sections.append(self._generate_group_table(result))
        
        sorted_groups = sorted(
            [(k, result.groups[k], result.diff_lines[k]) for k in result.groups.keys()],
            key=lambda x: x[1].total_diff(),
            reverse=True
        )

        for group_key, stats, diff_lines in sorted_groups:
            if show_diffs_only and stats.total_diff() == 0:
                continue

            rows_html = self._generate_rows_from_lines(diff_lines, context_lines, show_all)
            
            section = f'''
        <div class="group-section">
            <div class="group-header">
                <h3>分组: {self.escape_html(group_key)}</h3>
                <div class="group-stats">
                    <span>A: {stats.lines_in_a}</span>
                    <span>B: {stats.lines_in_b}</span>
                    <span>仅A: {stats.only_a_count}</span>
                    <span>仅B: {stats.only_b_count}</span>
                    <span>不同: {stats.different_count}</span>
                </div>
            </div>
{self._wrap_diff_table(rows_html)}
        </div>
'''
            sections.append(section)

        return "\n".join(sections)

    def _generate_group_table(self, result: GroupedDiffResult) -> str:
        """生成分组统计表"""
        sorted_groups = sorted(
            result.groups.values(),
            key=lambda g: g.total_diff(),
            reverse=True
        )

        rows = []
        for stats in sorted_groups:
            diff_count = stats.total_diff()
            diff_class = "has-diff" if diff_count > 0 else "no-diff"
            row = f'''
                <tr>
                    <td class="group-key">{self.escape_html(stats.group_key)}</td>
                    <td>{stats.lines_in_a}</td>
                    <td>{stats.lines_in_b}</td>
                    <td>{stats.only_a_count}</td>
                    <td>{stats.only_b_count}</td>
                    <td>{stats.different_count}</td>
                    <td class="diff-count {diff_class}">{diff_count}</td>
                </tr>
'''
            rows.append(row)

        return f'''
        <div class="summary">
            <h2>分组统计</h2>
            <table class="group-table">
                <thead>
                    <tr>
                        <th>分组键</th>
                        <th>A行数</th>
                        <th>B行数</th>
                        <th>仅A</th>
                        <th>仅B</th>
                        <th>不同</th>
                        <th>总差异</th>
                    </tr>
                </thead>
                <tbody>
{"".join(rows)}
                </tbody>
            </table>
        </div>
'''

    def _generate_rows_from_lines(self, lines: List[DiffLine], context_lines: int, 
                                   show_all: bool) -> str:
        """从 DiffLine 列表生成差异行 HTML"""
        if not show_all and lines:
            display_indices = set()
            for i, line in enumerate(lines):
                if line.diff_type != DiffType.UNCHANGED:
                    for j in range(max(0, i - context_lines), 
                                   min(len(lines), i + context_lines + 1)):
                        display_indices.add(j)
            display_list = [(i, lines[i]) for i in sorted(display_indices)]
        else:
            display_list = [(i, line) for i, line in enumerate(lines)]

        if not display_list:
            return self._row_ellipsis("无差异")

        rows = []
        last_idx = -1

        for idx, dl in display_list:
            if last_idx >= 0 and idx > last_idx + 1:
                rows.append(self._row_ellipsis(f"省略 {idx - last_idx - 1} 行"))

            if dl.diff_type == DiffType.ONLY_A:
                rows.append(self._row_only_a(dl))
            elif dl.diff_type == DiffType.ONLY_B:
                rows.append(self._row_only_b(dl))
            elif dl.diff_type == DiffType.DIFFERENT:
                rows.append(self._row_different(dl))
            elif dl.diff_type == DiffType.UNCHANGED:
                rows.append(self._row_unchanged(dl))

            last_idx = idx

        return "\n".join(rows)

    def _wrap_diff_table(self, rows_html: str) -> str:
        """包装差异表格"""
        return f'''
        <table class="diff-table">
            <thead>
                <tr>
                    <th>行号</th>
                    <th></th>
                    <th>内容</th>
                </tr>
            </thead>
            <tbody>
{rows_html}
            </tbody>
        </table>
'''


def main():
    parser = argparse.ArgumentParser(
        description="logdiff - 比较两个日志文件的差异",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 基本比较
  logdiff log1.txt log2.txt

  # 忽略时间戳和进程ID
  logdiff log1.txt log2.txt -i timestamp -i pid

  # 按 IP 地址分组比较
  logdiff log1.txt log2.txt -g ip

  # 按自定义正则分组
  logdiff log1.txt log2.txt -g "user=(\\w+)"

  # 三种输出模式
  logdiff log1.txt log2.txt -m summary    # 仅统计
  logdiff log1.txt log2.txt -m detailed   # 逐行对比（默认）
  logdiff log1.txt log2.txt -m unified    # 类似 git diff

  # 分组比较 + unified 模式
  logdiff log1.txt log2.txt -g ip -m unified

  # 导出 HTML 报告
  logdiff log1.txt log2.txt -o report.html
  logdiff log1.txt log2.txt -g ip -o grouped_report.html

预定义忽略模式:
  timestamp - 匹配常见时间戳格式
  pid       - 匹配进程ID
  uuid      - 匹配 UUID
  ip        - 匹配 IP 地址
  number    - 匹配所有数字

预定义分组模式:
  ip        - 提取 IP 地址
  ipv6      - 提取 IPv6 地址
  url       - 提取完整 URL（含查询字符串）
  path      - 提取 URL 路径（不含查询字符串）
  method    - 提取 HTTP 方法 (GET/POST/...)
  status    - 提取 HTTP 状态码
  user      - 提取用户名
  session   - 提取会话ID
        """
    )

    parser.add_argument("file_a", help="第一个日志文件路径")
    parser.add_argument("file_b", help="第二个日志文件路径")
    parser.add_argument(
        "-i", "--ignore-pattern", action="append", dest="patterns",
        help="正则表达式模式，用于忽略动态部分（可多次使用）。支持预定义模式: timestamp, pid, uuid, ip, number"
    )
    parser.add_argument(
        "-g", "--group-by", dest="group_by",
        help="分组模式，按指定字段分组后比较。支持预定义分组模式: ip, url, path, method, status 等，或自定义正则表达式（使用捕获组提取分组键）"
    )
    parser.add_argument(
        "-m", "--mode", dest="mode", default="detailed",
        choices=["summary", "detailed", "unified"],
        help="输出模式: summary（仅统计）、detailed（逐行对比，默认）、unified（类似 git diff 格式）"
    )
    parser.add_argument(
        "--ignore-case", action="store_true",
        help="忽略大小写比较"
    )
    parser.add_argument(
        "-o", "--output-html", dest="html_output",
        help="输出 HTML 差异报告的路径"
    )
    parser.add_argument(
        "--no-color", action="store_true",
        help="禁用终端颜色输出"
    )
    parser.add_argument(
        "--context", type=int, default=2,
        help="差异上下文行数（默认: 2）"
    )
    parser.add_argument(
        "--show-all", action="store_true",
        help="显示所有行，而不仅仅是差异行及其上下文"
    )
    parser.add_argument(
        "--show-all-groups", action="store_true", dest="show_all_groups",
        help="分组模式下显示所有分组，包括无差异的分组"
    )
    parser.add_argument(
        "-s", "--summary", action="store_true",
        help="只显示摘要信息，不显示详细差异（等价于 -m summary）"
    )

    args = parser.parse_args()

    try:
        normalizer = LogNormalizer(
            patterns=args.patterns,
            ignore_case=args.ignore_case
        )

        differ = LogDiffer(normalizer=normalizer)
        
        use_color = not args.no_color
        if sys.platform == "win32":
            import os
            os.system("")

        reporter = ConsoleReporter(use_color=use_color)
        html_reporter = HtmlReporter()
        
        if args.summary:
            output_mode = OutputMode.SUMMARY
        else:
            output_mode = OutputMode(args.mode)

        if args.group_by:
            group_extractor = GroupExtractor(
                pattern=args.group_by,
                ignore_case=args.ignore_case
            )
            
            print(f"\n按分组模式比较: {args.group_by}", file=sys.stderr)
            result = differ.compare_grouped(args.file_a, args.file_b, group_extractor)
            
            reporter.print_grouped_summary(result)
            
            if output_mode == OutputMode.DETAILED:
                reporter.print_grouped_detailed(
                    result,
                    context_lines=args.context,
                    show_all=args.show_all,
                    show_diffs_only=not args.show_all_groups
                )
            elif output_mode == OutputMode.UNIFIED:
                print("\n提示: 分组模式下 unified 格式显示为逐行对比", file=sys.stderr)
                reporter.print_grouped_detailed(
                    result,
                    context_lines=args.context,
                    show_all=args.show_all,
                    show_diffs_only=not args.show_all_groups
                )
            
            if args.html_output:
                html_content = html_reporter.generate_grouped(
                    result,
                    context_lines=args.context,
                    show_all=args.show_all,
                    show_diffs_only=not args.show_all_groups
                )
                with open(args.html_output, "w", encoding="utf-8") as f:
                    f.write(html_content)
                print(f"HTML 报告已保存到: {args.html_output}")
                print()
        else:
            result = differ.compare(args.file_a, args.file_b)
            
            reporter.print_summary(result)
            
            if output_mode == OutputMode.DETAILED:
                reporter.print_diff(
                    result,
                    context_lines=args.context,
                    show_all=args.show_all
                )
            elif output_mode == OutputMode.UNIFIED:
                reporter.print_unified(
                    result,
                    context_lines=args.context
                )
            
            if args.html_output:
                html_content = html_reporter.generate(
                    result,
                    context_lines=args.context,
                    show_all=args.show_all
                )
                with open(args.html_output, "w", encoding="utf-8") as f:
                    f.write(html_content)
                print(f"HTML 报告已保存到: {args.html_output}")
                print()

    except PatternError as e:
        print(f"\n错误: {e}", file=sys.stderr)
        sys.exit(1)
    except FileTooLargeError as e:
        print(f"\n错误: {e}", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError as e:
        print(f"\n错误: 文件不存在 - {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        import traceback
        traceback.print_exc()
        print(f"\n错误: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
