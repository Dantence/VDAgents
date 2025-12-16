#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
from typing import Dict, Set, Optional

from tree_sitter import Language, Parser, Node, Tree
import tree_sitter_c as tsc

# ===================== 初始化 C 语言解析器（适配 py-tree-sitter 0.25+） =====================

# 对于 tree-sitter-c，新版用法是：
# C_LANGUAGE = Language(tsc.language())
C_LANGUAGE = Language(tsc.language())

# 新版 Parser 的构造函数：Parser(language, *, included_ranges=None, timeout_micros=None)
# 不再有 parser.set_language()
parser = Parser(C_LANGUAGE)


# ===================== 遍历语法树 / 子树 =====================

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


# ===================== 辅助函数 =====================

def get_first_identifier_text(node: Node) -> Optional[str]:
    """
    在 node 的子树中找到第一个 identifier，返回其文本（str）。
    """
    for n in traverse_subtree(node):
        if n.type == "identifier":
            return n.text.decode("utf-8")
    return None


def get_function_definitions(root: Node) -> Dict[str, Node]:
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


def get_callees_of_function(func_node: Node) -> Set[str]:
    """
    在一个函数定义节点内部，找到所有被调用的函数名（callees）。
    返回 set[str]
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


def get_node_source(node: Node) -> str:
    """
    获取某个节点对应的完整源码文本。
    Node.text 是 bytes，这里转成 str。
    """
    return node.text.decode("utf-8")


# ===================== 主逻辑：分析 caller / callee =====================

def analyze_file(filename: str, target_func_name: str) -> None:
    # 读取 C 源码
    with open(filename, "rb") as reader:
        code = reader.read()

    # 解析语法树（py-tree-sitter 0.25+：parser 已经带 language，直接 parse）
    tree: Tree = parser.parse(code)
    root: Node = tree.root_node

    # 所有函数定义
    func_defs = get_function_definitions(root)

    if target_func_name not in func_defs:
        print(f"[!] Function '{target_func_name}' not found in file.")
        return

    target_node = func_defs[target_func_name]

    # 1. 该函数的 callees
    callees = get_callees_of_function(target_node)

    # 2. 找 callers：遍历所有函数，看谁调用了 target_func_name
    callers: Set[str] = set()
    for name, node in func_defs.items():
        if name == target_func_name:
            continue
        callees_of_this = get_callees_of_function(node)
        if target_func_name in callees_of_this:
            callers.add(name)

    # ===================== 输出结果 =====================

    print("=" * 80)
    print(f"Target function: {target_func_name}")
    print("=" * 80)
    print(get_node_source(target_node))
    print()

    # 输出 callees
    print("=" * 80)
    print("Callees (functions called by target):")
    print("=" * 80)
    if not callees:
        print("(none)")
    else:
        for callee in sorted(callees):
            print(f"\n---- callee: {callee} ----")
            node = func_defs.get(callee)
            if node is not None:
                print(get_node_source(node))
            else:
                print("[Definition not found in this file]")

    # 输出 callers
    print("\n" + "=" * 80)
    print("Callers (functions that call target):")
    print("=" * 80)
    if not callers:
        print("(none)")
    else:
        for caller in sorted(callers):
            print(f"\n---- caller: {caller} ----")
            node = func_defs.get(caller)
            if node is not None:
                print(get_node_source(node))
            else:
                print("[Definition not found in this file]")


# ===================== 脚本入口 =====================

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage: python {sys.argv[0]} <c_file> <function_name>")
        sys.exit(1)

    c_file = sys.argv[1]
    func_name = sys.argv[2]
    analyze_file(c_file, func_name)
