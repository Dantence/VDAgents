#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
工具说明（基于 tree-sitter 解析 C 源码）：

核心类：CFileCallGraph

初始化：
    graph = CFileCallGraph("example.c")

工具方法：
    1. get_code_by_function_name(function_name: str) -> str
       根据函数名返回该函数完整实现代码；如果找不到返回空字符串 ""。

    2. get_callees_of_function(function_name: str) -> list[str]
       根据函数名，获取该函数的所有 callee（被调用的函数名列表）；
       如果函数不存在或没有 callee，返回空列表 []。

    3. get_callers_of_function(function_name: str) -> list[str]
       根据函数名，获取该函数的所有 caller（调用它的函数名列表）；
       如果函数不存在或没有 caller，返回空列表 []。

    4. get_callee_chain_of_function(
           function_name: str,
           max_depth: int = 2,
           ignore_funcs: Optional[list[str]] = None,
       ) -> list[list[dict]]
       说明：
         - 输入：
             function_name: 起始函数名
             max_depth: 最大调用深度（默认 2，按“边”计数：f->g 为 depth=1）
             ignore_funcs: 需要忽略的函数名列表，如果 callee 在该列表中，
                           则仍会作为链条的叶子节点输出，但不会继续展开其后续链条。
         - 返回：
             一个列表 chains，
             chains 中的每个元素是一个 chain（也是列表），
             每个 chain 中的元素是 dict，包含：
                 {
                     "function_name": <函数名>,
                     "code": <该函数的源码字符串（找不到定义则为 ""）>
                 }
"""

import sys
from typing import Dict, Set, Optional, List

from tree_sitter import Language, Parser, Node, Tree
import tree_sitter_c as tsc

# ===================== 初始化 C 语言解析器（适配 py-tree-sitter 0.25+） =====================

C_LANGUAGE = Language(tsc.language())
parser = Parser(C_LANGUAGE)


# ===================== 通用辅助函数 =====================

def traverse_subtree(root: Node):
    """
    遍历从 root 开始的子树（等价于官方示例 traverse_tree 的 Node 版本）。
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


def get_first_identifier_text(node: Node) -> Optional[str]:
    """
    在 node 的子树中找到第一个 identifier，返回其文本（str）。
    """
    for n in traverse_subtree(node):
        if n.type == "identifier":
            return n.text.decode("utf-8")
    return None


def get_node_source(node: Node) -> str:
    """
    获取某个节点对应的完整源码文本（Node.text 是 bytes，这里转成 str）。
    """
    return node.text.decode("utf-8")


def collect_function_definitions(root: Node) -> Dict[str, Node]:
    """
    找出所有函数定义：返回 {func_name: function_definition_node}
    root 一般传 tree.root_node
    """
    funcs: Dict[str, Node] = {}

    for node in traverse_subtree(root):
        if node.type != "function_definition":
            continue

        # C 语法里，函数名通常在 declarator 里
        declarator = node.child_by_field_name("declarator")
        name: Optional[str] = None

        if declarator is not None:
            name = get_first_identifier_text(declarator)

        if name is None:
            # 兜底：在整个 function_definition 里找第一个 identifier
            name = get_first_identifier_text(node)

        if name is None:
            continue

        funcs[name] = node

    return funcs


def collect_callees_from_function_node(func_node: Node) -> Set[str]:
    """
    在一个函数定义节点内部，找到所有被调用的函数名（callees），返回 set[str]。
    仅分析简单形式：identifier(...) 的调用。
    """
    callees: Set[str] = set()

    for node in traverse_subtree(func_node):
        if node.type != "call_expression":
            continue

        func_expr = node.child_by_field_name("function")
        if func_expr is None:
            continue

        # 常见情况：function 节点本身是 identifier
        if func_expr.type == "identifier":
            name = func_expr.text.decode("utf-8")
            callees.add(name)

    return callees


# ===================== 核心类：单文件调用图分析 =====================

class CFileCallGraph:
    """
    针对单个 C 文件构建调用关系的工具类。
    初始化时解析语法树、收集所有函数定义和调用关系。
    """

    def __init__(self, filename: str):
        self.filename = filename

        with open(filename, "rb") as reader:
            self._code_bytes: bytes = reader.read()

        self._tree: Tree = parser.parse(self._code_bytes)
        self._root: Node = self._tree.root_node

        # {func_name: function_definition_node}
        self._func_defs: Dict[str, Node] = collect_function_definitions(self._root)

        # {func_name: set(callee_names)}
        self._callees_map: Dict[str, Set[str]] = {}
        # {func_name: set(caller_names)}
        self._callers_map: Dict[str, Set[str]] = {}

        self._build_call_maps()

    # ---------- 内部：构建调用图 ----------

    def _build_call_maps(self) -> None:
        """
        构建：
            - self._callees_map: 每个函数调用了哪些函数
            - self._callers_map: 每个函数被哪些函数调用
        """
        for fname, fnode in self._func_defs.items():
            callees = collect_callees_from_function_node(fnode)
            self._callees_map[fname] = callees

        callers_map: Dict[str, Set[str]] = {}
        for caller, callees in self._callees_map.items():
            for callee in callees:
                callers_map.setdefault(callee, set()).add(caller)
        self._callers_map = callers_map

    # ===================== 1. get_code_by_function_name =====================

    def get_code_by_function_name(self, function_name: str) -> str:
        """
        根据函数名，返回该函数的完整实现代码。
        如果找不到该函数定义，则返回空字符串 ""。
        """
        node = self._func_defs.get(function_name)
        if node is None:
            return ""
        return get_node_source(node)

    # ===================== 2. get_callees_of_function =====================

    def get_callees_of_function(self, function_name: str) -> List[str]:
        """
        根据函数名，获取该函数的所有 callee（被调用的函数名列表）。
        如果函数不存在或没有 callee，返回空列表。
        """
        callees = self._callees_map.get(function_name)
        if not callees:
            return []
        # 返回有序列表，便于调试/测试
        return sorted(callees)

    # ===================== 3. get_callers_of_function =====================

    def get_callers_of_function(self, function_name: str) -> List[str]:
        """
        根据函数名，获取该函数的所有 caller（调用它的函数名列表）。
        如果没有 caller 或函数不存在，返回空列表。
        """
        callers = self._callers_map.get(function_name)
        if not callers:
            return []
        return sorted(callers)

    # ===================== 4. get_callee_chain_of_function =====================

    def get_callee_chain_of_function(
        self,
        function_name: str,
        max_depth: int = 2,
        ignore_funcs: Optional[List[str]] = None,
    ) -> List[List[Dict[str, str]]]:
        """
        获取指定函数的 callee 调用链（向下展开），支持最大深度与忽略列表。

        参数：
            function_name: 起始函数名
            max_depth: 最大调用深度（默认 2，按调用边数计：f->g 为 depth=1）
            ignore_funcs: 需要忽略的函数名列表。
                          若 callee 在该列表中：
                              - 仍作为链条叶子节点输出；
                              - 但不再继续展开其后续的 chain。

        返回：
            chains: list[chain]
                chain: list[{"function_name": str, "code": str}]
        """
        if function_name not in self._func_defs:
            # 起始函数都不存在，直接返回空
            return []

        ignore_set: Set[str] = set(ignore_funcs or [])
        results: List[List[Dict[str, str]]] = []

        def get_code(name: str) -> str:
            node = self._func_defs.get(name)
            return get_node_source(node) if node is not None else ""

        def dfs(
            current_name: str,
            depth: int,
            current_chain: List[Dict[str, str]],
            visited: Set[str],
        ):
            """
            depth: 从起始函数到当前函数经过的“调用边”数量。
                   起始函数 depth = 0，起始 -> 第一个 callee 为 depth = 1。
            """
            # 如果当前链为空（起点情况），需要先把 current_name 放进去
            if not current_chain or current_chain[-1]["function_name"] != current_name:
                current_chain = current_chain + [
                    {"function_name": current_name, "code": get_code(current_name)}
                ]

            callees = self._callees_map.get(current_name, set())
            # 没有 callee，直接把当前链记为结果
            if not callees or depth >= max_depth:
                results.append(current_chain)
                return

            for callee in sorted(callees):
                if callee in visited:
                    # 避免递归/循环调用导致死循环
                    continue

                # 先把 callee 加入链
                callee_entry = {
                    "function_name": callee,
                    "code": get_code(callee),
                }
                new_chain = current_chain + [callee_entry]

                visited.add(callee)

                if callee in ignore_set:
                    # 在 ignore 列表中：作为叶子节点输出，但不再向下展开
                    results.append(new_chain)
                    visited.remove(callee)
                    continue

                # 未在 ignore 列表中，且还未超过最大深度，继续 DFS
                dfs(
                    current_name=callee,
                    depth=depth + 1,
                    current_chain=new_chain,
                    visited=visited,
                )
                visited.remove(callee)

        # 从起始函数开始 DFS
        dfs(
            current_name=function_name,
            depth=0,
            current_chain=[],
            visited={function_name},
        )

        return results


def get_caller_context(file_path: str, func_name: str) -> Dict[str, str]:
    """
    工具方法：给定单个 C 源文件与目标函数名，返回所有 caller 的源码。

    参数：
        file_path: 需要解析的单个 C 源码文件路径
        func_name: 目标函数名（被调用者）

    返回：
        dict[str, str]:
            key   = caller 函数名
            value = 对应 caller 函数的完整源码字符串
                    若某个 caller 在当前文件中没有定义（理论上不会），则为 ""。
                    若没有任何 caller，则返回空字典 {}。
    """
    graph = CFileCallGraph(file_path)

    # 找出所有 caller
    callers = graph.get_callers_of_function(func_name)
    if not callers:
        return {}

    # 收集每个 caller 的源码
    caller_code_map: Dict[str, str] = {}
    for caller in callers:
        caller_code_map[caller] = graph.get_code_by_function_name(caller)

    return caller_code_map


# ===================== 简单命令行入口（可选） =====================

def _demo_cli():
    """
    demo:
        python this_file.py <c_file> <function_name>
    打印：
        - 该函数源码
        - 直接 callees 列表
        - 直接 callers 列表
        - callee chains（默认 max_depth=2、无 ignore）
    """
    if len(sys.argv) != 3:
        print(f"Usage: python {sys.argv[0]} <c_file> <function_name>")
        sys.exit(1)

    c_file = sys.argv[1]
    func_name = sys.argv[2]

    graph = CFileCallGraph(c_file)

    print("=" * 80)
    print(f"[get_code_by_function_name] {func_name}")
    print("=" * 80)
    print(graph.get_code_by_function_name(func_name) or "[NOT FOUND]")
    print()

    print("=" * 80)
    print(f"[get_callees_of_function] {func_name}")
    print("=" * 80)
    print(graph.get_callees_of_function(func_name))
    print()

    print("=" * 80)
    print(f"[get_callers_of_function] {func_name}")
    print("=" * 80)
    print(graph.get_callers_of_function(func_name))
    print()

    print("=" * 80)
    print(f"[get_callee_chain_of_function] {func_name}, max_depth=2")
    print("=" * 80)
    chains = graph.get_callee_chain_of_function(func_name, max_depth=2)
    for i, chain in enumerate(chains, 1):
        print(f"Chain #{i}:")
        for item in chain:
            print(f"  -> {item['function_name']}")
        print()


if __name__ == "__main__":
    _demo_cli()
