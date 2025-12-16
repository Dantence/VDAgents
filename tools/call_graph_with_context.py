#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
带上下文的调用图生成工具

功能：
    - 读取数据集 primevul_test_paired.jsonl
    - 对每条记录生成两种调用图：
        1. func_graph: 仅基于目标函数代码的调用图
        2. context_graph: 基于完整文件上下文的调用图（以目标函数为入口）
    - 生成的图输出到 graph_with_context 目录

用法：
    python call_graph_with_context.py [--data DATA_PATH] [--file_content FILE_CONTENT_DIR] [--output OUTPUT_DIR] [--limit N]
"""

import sys
import os
import json
import argparse
import subprocess
from typing import Dict, Set, Optional, List
from pathlib import Path

from tree_sitter import Language, Parser, Node
import tree_sitter_c as tsc

# ===================== 初始化 C 语言解析器 =====================

C_LANGUAGE = Language(tsc.language())
parser = Parser(C_LANGUAGE)


# ===================== 通用辅助函数（复用自 call_graph.py） =====================

def traverse_subtree(root: Node):
    """
    遍历从 root 开始的子树（深度优先，先序遍历）
    """
    cursor = root.walk()
    visited_children = False

    while True:
        if not visited_children:
            yield cursor.node
            if not cursor.goto_first_child():
                visited_children = True
        elif cursor.goto_next_sibling():
            visited_children = False
        elif not cursor.goto_parent():
            break


def get_first_identifier_text(node: Optional[Node]) -> Optional[str]:
    """
    在 node 的子树中找到第一个 identifier，返回其文本
    """
    if node is None:
        return None

    for n in traverse_subtree(node):
        if n.type == "identifier":
            return n.text.decode("utf-8")
    return None


def get_node_source(node: Node) -> str:
    """获取节点对应的源码文本"""
    return node.text.decode("utf-8")


def collect_function_definitions(root: Node) -> Dict[str, Node]:
    """找出所有函数定义：返回 {func_name: function_definition_node}"""
    funcs: Dict[str, Node] = {}

    for node in traverse_subtree(root):
        if node.type != "function_definition":
            continue

        declarator = node.child_by_field_name("declarator")
        name: Optional[str] = None

        if declarator is not None:
            name = get_first_identifier_text(declarator)

        if name is None:
            name = get_first_identifier_text(node)

        if name is None:
            continue

        funcs[name] = node

    return funcs


def collect_callees_from_function_node(func_node: Node) -> Set[str]:
    """在一个函数定义节点内部，找到所有被调用的函数名"""
    callees: Set[str] = set()

    for node in traverse_subtree(func_node):
        if node.type != "call_expression":
            continue

        func_expr = node.child_by_field_name("function")
        if func_expr is None:
            continue

        if func_expr.type == "identifier":
            name = func_expr.text.decode("utf-8")
            callees.add(name)

    return callees


# ===================== 调用图类 =====================

class CCallGraph:
    """
    C 源码调用图分析类
    """

    def __init__(self, code: str, filename: str = "<memory>"):
        self.filename = filename
        self._code_bytes = code.encode("utf-8")
        self._tree = parser.parse(self._code_bytes)
        self._root: Node = self._tree.root_node

        # {func_name: function_definition_node}
        self._func_defs: Dict[str, Node] = collect_function_definitions(self._root)

        # {func_name: set(callee_names)}
        self._callees_map: Dict[str, Set[str]] = {}
        # {func_name: set(caller_names)}
        self._callers_map: Dict[str, Set[str]] = {}

        self._build_call_maps()

    def _build_call_maps(self) -> None:
        """构建调用关系图"""
        for fname, fnode in self._func_defs.items():
            callees = collect_callees_from_function_node(fnode)
            self._callees_map[fname] = callees

        callers_map: Dict[str, Set[str]] = {}
        for caller, callees in self._callees_map.items():
            for callee in callees:
                callers_map.setdefault(callee, set()).add(caller)
        self._callers_map = callers_map

    def get_function_names(self) -> List[str]:
        """返回所有函数名"""
        return list(self._func_defs.keys())

    def get_callees_of_function(self, function_name: str) -> List[str]:
        """获取某函数调用的所有函数"""
        callees = self._callees_map.get(function_name)
        if not callees:
            return []
        return sorted(callees)

    def get_callers_of_function(self, function_name: str) -> List[str]:
        """获取调用某函数的所有函数"""
        callers = self._callers_map.get(function_name)
        if not callers:
            return []
        return sorted(callers)

    def to_dot_full(self) -> str:
        """输出完整调用图的 DOT 格式"""
        lines: List[str] = []
        lines.append("digraph CallGraph {")
        lines.append("    rankdir=LR;")
        lines.append("    node [shape=ellipse];")

        for func_name in sorted(self._func_defs.keys()):
            lines.append(f'    "{func_name}";')

        for caller, callees in self._callees_map.items():
            for callee in sorted(callees):
                lines.append(f'    "{caller}" -> "{callee}";')

        lines.append("}")
        return "\n".join(lines)

    def to_dot_for_entry(self, entry_func: str, include_callers: bool = False, max_depth: int = -1) -> str:
        """
        以 entry_func 为入口生成调用子图
        
        Args:
            entry_func: 入口函数名
            include_callers: 是否包含调用该函数的函数（上游）
            max_depth: 最大遍历深度，-1 表示无限制
        """
        nodes: Set[str] = set()
        edges: Set[tuple] = set()

        # BFS 遍历 callees（下游）
        queue = [(entry_func, 0)]
        visited = set()
        
        while queue:
            func, depth = queue.pop(0)
            if func in visited:
                continue
            if max_depth >= 0 and depth > max_depth:
                continue
            visited.add(func)
            nodes.add(func)

            callees = self._callees_map.get(func, set())
            for callee in callees:
                edges.add((func, callee))
                nodes.add(callee)
                if callee in self._func_defs and callee not in visited:
                    queue.append((callee, depth + 1))

        # 可选：包含 callers（上游）
        if include_callers:
            queue = [(entry_func, 0)]
            visited_callers = {entry_func}
            
            while queue:
                func, depth = queue.pop(0)
                if max_depth >= 0 and depth > max_depth:
                    continue

                callers = self._callers_map.get(func, set())
                for caller in callers:
                    if caller not in visited_callers:
                        visited_callers.add(caller)
                        nodes.add(caller)
                        edges.add((caller, func))
                        if caller in self._func_defs:
                            queue.append((caller, depth + 1))

        # 构造 DOT
        lines: List[str] = []
        lines.append("digraph CallGraph {")
        lines.append("    rankdir=LR;")
        lines.append("    node [shape=ellipse];")
        
        # 标记入口函数
        for name in sorted(nodes):
            if name == entry_func:
                lines.append(f'    "{name}" [style=filled, fillcolor=lightblue];')
            elif name in self._func_defs:
                lines.append(f'    "{name}";')
            else:
                # 外部函数用虚线框
                lines.append(f'    "{name}" [style=dashed];')

        for caller, callee in sorted(edges):
            lines.append(f'    "{caller}" -> "{callee}";')

        lines.append("}")
        return "\n".join(lines)


# ===================== 从函数代码提取函数名 =====================

def extract_function_name(func_code: str) -> Optional[str]:
    """从函数代码中提取函数名"""
    code_bytes = func_code.encode("utf-8")
    tree = parser.parse(code_bytes)
    root = tree.root_node
    
    funcs = collect_function_definitions(root)
    if funcs:
        # 返回第一个找到的函数名
        return list(funcs.keys())[0]
    return None


# ===================== 图生成函数 =====================

def generate_graph_png(dot_str: str, output_path: str) -> bool:
    """
    使用 graphviz 的 dot 命令生成 PNG 图像
    
    Returns:
        bool: 是否成功生成
    """
    try:
        subprocess.run(
            ["dot", "-Tpng", "-o", output_path],
            input=dot_str.encode("utf-8"),
            check=True,
            capture_output=True
        )
        return True
    except subprocess.CalledProcessError as e:
        print(f"Warning: dot command failed for {output_path}: {e.stderr.decode()}", file=sys.stderr)
        return False
    except FileNotFoundError:
        print("Error: graphviz 'dot' command not found. Please install graphviz.", file=sys.stderr)
        return False


def generate_graph_svg(dot_str: str, output_path: str) -> bool:
    """
    使用 graphviz 的 dot 命令生成 SVG 图像
    """
    try:
        subprocess.run(
            ["dot", "-Tsvg", "-o", output_path],
            input=dot_str.encode("utf-8"),
            check=True,
            capture_output=True
        )
        return True
    except subprocess.CalledProcessError as e:
        print(f"Warning: dot command failed for {output_path}: {e.stderr.decode()}", file=sys.stderr)
        return False
    except FileNotFoundError:
        print("Error: graphviz 'dot' command not found. Please install graphviz.", file=sys.stderr)
        return False


def save_dot_file(dot_str: str, output_path: str) -> bool:
    """保存 DOT 文件"""
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(dot_str)
        return True
    except Exception as e:
        print(f"Warning: failed to save DOT file {output_path}: {e}", file=sys.stderr)
        return False


# ===================== 主处理函数 =====================

def process_dataset(
    data_path: str,
    file_content_dir: str,
    output_dir: str,
    limit: int = -1,
    output_format: str = "dot",  # "dot", "png", "svg", "all"
    include_callers: bool = True
):
    """
    处理数据集，生成调用图
    
    Args:
        data_path: 数据集路径 (jsonl)
        file_content_dir: 文件上下文目录
        output_dir: 输出目录
        limit: 处理条数限制，-1 表示全部处理
        output_format: 输出格式
        include_callers: 是否在上下文图中包含调用该函数的上游函数
    """
    # 创建输出目录
    os.makedirs(output_dir, exist_ok=True)
    
    # 统计信息
    stats = {
        "total": 0,
        "processed": 0,
        "func_graph_generated": 0,
        "context_graph_generated": 0,
        "context_not_found": 0,
        "func_name_not_found": 0,
        "errors": 0
    }
    
    # 读取数据集
    with open(data_path, "r", encoding="utf-8") as f:
        for line_num, line in enumerate(f):
            if limit >= 0 and line_num >= limit:
                break
                
            stats["total"] += 1
            
            try:
                record = json.loads(line.strip())
            except json.JSONDecodeError as e:
                print(f"Warning: JSON decode error at line {line_num + 1}: {e}", file=sys.stderr)
                stats["errors"] += 1
                continue
            
            # 提取字段
            idx = record.get("idx", line_num)
            project = record.get("project", "unknown")
            func_code = record.get("func", "")
            file_hash = record.get("file_hash")
            func_hash = record.get("func_hash")
            
            if not func_code:
                print(f"Warning: empty func at record {idx}", file=sys.stderr)
                stats["errors"] += 1
                continue
            
            # 提取函数名
            func_name = extract_function_name(func_code)
            if not func_name:
                print(f"Warning: cannot extract function name at record {idx}", file=sys.stderr)
                stats["func_name_not_found"] += 1
                continue
            
            # 使用 func_hash 作为文件名基础（确保唯一性）
            base_name = str(func_hash) if func_hash else f"{idx}_{func_name}"
            
            # 检查是否有上下文文件
            context_file_path = None
            has_context = False
            if file_hash:
                context_file_path = os.path.join(file_content_dir, project, f"{file_hash}.txt")
                has_context = os.path.exists(context_file_path)
            
            if has_context:
                # 有上下文文件：生成上下文调用图
                try:
                    with open(context_file_path, "r", encoding="utf-8", errors="ignore") as cf:
                        context_code = cf.read()
                    
                    context_graph = CCallGraph(context_code, filename=context_file_path)
                    
                    # 检查目标函数是否在上下文中
                    target_func = func_name
                    if func_name not in context_graph.get_function_names():
                        # 函数名可能在上下文中有变化，尝试模糊匹配
                        available_funcs = context_graph.get_function_names()
                        matched_func = None
                        for af in available_funcs:
                            if func_name in af or af in func_name:
                                matched_func = af
                                break
                        if matched_func:
                            target_func = matched_func
                        else:
                            target_func = None
                    
                    if target_func:
                        context_dot = context_graph.to_dot_for_entry(
                            target_func, 
                            include_callers=include_callers
                        )
                        
                        graph_path = os.path.join(output_dir, f"{base_name}")
                        
                        if output_format in ("dot", "all"):
                            save_dot_file(context_dot, graph_path + ".dot")
                        if output_format in ("png", "all"):
                            generate_graph_png(context_dot, graph_path + ".png")
                        if output_format in ("svg", "all"):
                            generate_graph_svg(context_dot, graph_path + ".svg")
                        
                        stats["context_graph_generated"] += 1
                    else:
                        # 在上下文中找不到函数，退回到只生成函数本身的调用图
                        print(f"Warning: function '{func_name}' not found in context at record {idx}, falling back to func-only graph", file=sys.stderr)
                        func_graph = CCallGraph(func_code)
                        func_dot = func_graph.to_dot_for_entry(func_name, include_callers=False)
                        
                        graph_path = os.path.join(output_dir, f"{base_name}")
                        
                        if output_format in ("dot", "all"):
                            save_dot_file(func_dot, graph_path + ".dot")
                        if output_format in ("png", "all"):
                            generate_graph_png(func_dot, graph_path + ".png")
                        if output_format in ("svg", "all"):
                            generate_graph_svg(func_dot, graph_path + ".svg")
                        
                        stats["func_graph_generated"] += 1
                        stats["context_not_found"] += 1
                        
                except Exception as e:
                    print(f"Warning: failed to generate context graph for record {idx}: {e}", file=sys.stderr)
                    stats["errors"] += 1
            else:
                # 没有上下文文件：只生成函数本身的调用图
                try:
                    func_graph = CCallGraph(func_code)
                    func_dot = func_graph.to_dot_for_entry(func_name, include_callers=False)
                    
                    graph_path = os.path.join(output_dir, f"{base_name}")
                    
                    if output_format in ("dot", "all"):
                        save_dot_file(func_dot, graph_path + ".dot")
                    if output_format in ("png", "all"):
                        generate_graph_png(func_dot, graph_path + ".png")
                    if output_format in ("svg", "all"):
                        generate_graph_svg(func_dot, graph_path + ".svg")
                    
                    stats["func_graph_generated"] += 1
                    stats["context_not_found"] += 1
                    
                except Exception as e:
                    print(f"Warning: failed to generate func graph for record {idx}: {e}", file=sys.stderr)
                    stats["errors"] += 1
            
            stats["processed"] += 1
            
            # 进度输出
            if stats["processed"] % 100 == 0:
                print(f"Processed {stats['processed']} records...", file=sys.stderr)
    
    return stats


# ===================== 命令行入口 =====================

def main():
    parser_cli = argparse.ArgumentParser(
        description="生成带上下文的调用图",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # 获取脚本所在目录的父目录作为默认项目根目录
    script_dir = Path(__file__).parent.parent
    
    parser_cli.add_argument(
        "--data", "-d",
        default=str(script_dir / "data" / "primevul_test_paired.jsonl"),
        help="数据集路径 (jsonl 格式)"
    )
    
    parser_cli.add_argument(
        "--file_content", "-f",
        default=str(script_dir / "file_content"),
        help="文件上下文目录"
    )
    
    parser_cli.add_argument(
        "--output", "-o",
        default=str(script_dir / "graph_with_context"),
        help="输出目录"
    )
    
    parser_cli.add_argument(
        "--limit", "-l",
        type=int,
        default=-1,
        help="处理条数限制，-1 表示全部处理"
    )
    
    parser_cli.add_argument(
        "--format",
        choices=["dot", "png", "svg", "all"],
        default="png",
        help="输出格式：dot (仅 DOT 文件), png, svg, all (全部格式)"
    )
    
    parser_cli.add_argument(
        "--no-callers",
        action="store_true",
        help="在上下文图中不包含调用该函数的上游函数"
    )
    
    args = parser_cli.parse_args()
    
    print(f"数据集: {args.data}")
    print(f"上下文目录: {args.file_content}")
    print(f"输出目录: {args.output}")
    print(f"输出格式: {args.format}")
    print(f"处理限制: {'全部' if args.limit < 0 else args.limit}")
    print(f"包含上游调用: {not args.no_callers}")
    print("-" * 50)
    
    # 检查输入文件
    if not os.path.exists(args.data):
        print(f"Error: 数据集不存在: {args.data}", file=sys.stderr)
        sys.exit(1)
    
    if not os.path.exists(args.file_content):
        print(f"Error: 上下文目录不存在: {args.file_content}", file=sys.stderr)
        sys.exit(1)
    
    # 处理数据集
    stats = process_dataset(
        data_path=args.data,
        file_content_dir=args.file_content,
        output_dir=args.output,
        limit=args.limit,
        output_format=args.format,
        include_callers=not args.no_callers
    )
    
    # 打印统计信息
    print("-" * 50)
    print("处理完成！统计信息：")
    print(f"  总记录数: {stats['total']}")
    print(f"  成功处理: {stats['processed']}")
    print(f"  函数图生成: {stats['func_graph_generated']}")
    print(f"  上下文图生成: {stats['context_graph_generated']}")
    print(f"  上下文未找到: {stats['context_not_found']}")
    print(f"  函数名提取失败: {stats['func_name_not_found']}")
    print(f"  错误数: {stats['errors']}")


if __name__ == "__main__":
    main()

